// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {PolicyStore} from "../../contracts/PolicyStore.sol";
import {IPolicyVerifier} from "../../contracts/interfaces/IPolicyVerifier.sol";
import {StealthAccount} from "../../contracts/StealthAccount.sol";
import {AccountLogic} from "../../contracts/AccountLogic.sol";
import {Encoding} from "../../contracts/libraries/Encoding.sol";
import {AccountLogicV2} from "../../contracts/AccountLogicV2.sol";

contract HalmosVerifier is IPolicyVerifier {
    function verifierId() external pure returns (bytes32) {
        return bytes32(uint256(7));
    }

    function verify(bytes calldata, uint256[17] calldata) external pure {}
}

/// @notice Accepts a spend only when the proof bytes match one pinned sighash.
/// The account recomputes the sighash from the call and the current nonce, so a
/// replay or a changed recipient fails here.
contract SighashVerifier is IPolicyVerifier {
    bytes32 public expectedSighash;

    function bind(bytes32 expectedSighash_) external {
        expectedSighash = expectedSighash_;
    }

    function verifierId() external pure returns (bytes32) {
        return bytes32(uint256(7));
    }

    function verify(bytes calldata proof, uint256[17] calldata input) external view {
        if (proof.length != 1 || proof[0] != 0x01) revert("proof");
        if (expectedSighash == bytes32(0)) revert("unbound");
        (uint256 hi, uint256 lo) = Encoding.limbs(expectedSighash);
        if (input[2] != hi || input[3] != lo) revert("sighash");
    }
}

contract AcceptAllVerifier is IPolicyVerifier {
    function verifierId() external pure returns (bytes32) {
        return bytes32(uint256(7));
    }

    function verify(bytes calldata, uint256[17] calldata) external pure {}
}

contract LevelVerifier is IPolicyVerifier {
    bytes32 public expectedSighash;
    uint256 public expectedUpdate;

    function bind(bytes32 sighash, uint256 isUpdate) external {
        expectedSighash = sighash;
        expectedUpdate = isUpdate;
    }

    function verifierId() external pure returns (bytes32) {
        return bytes32(uint256(7));
    }

    function verify(bytes calldata proof, uint256[17] calldata input) external view {
        if (proof.length != 1 || proof[0] != 0x01) revert("proof");
        if (input[16] != expectedUpdate) revert("level");
        (uint256 hi, uint256 lo) = Encoding.limbs(expectedSighash);
        if (input[2] != hi || input[3] != lo) revert("sighash");
    }
}

/// @notice Symbolic checks against the real PolicyStore and StealthAccount.
/// The accepting verifier lets the guarded checks be the only reason a call
/// can revert. Each check is paired with a mutation run that removes the guard
/// and must then fail.
contract PolicyStoreHalmosTest is Test {
    PolicyStore store;
    HalmosVerifier verifier;
    bytes32 constant KEY = bytes32(uint256(0xA11CE));
    bytes32 constant NEXT = bytes32(uint256(0xB0B));
    bytes32 constant NEXT2 = bytes32(uint256(0xC0C));

    function setUp() public {
        verifier = new HalmosVerifier();
        store = new PolicyStore(verifier);
    }


    function check_zeroCommitmentReverts() public {
        try store.set(KEY, bytes32(0), 0, hex"01") {
            assert(false);
        } catch {
            assert(store.policyCommitments(KEY) == bytes32(0));
        }
    }

    function check_defaultPolicyRestoreReverts() public {
        try store.set(KEY, KEY, 0, hex"01") {
            assert(false);
        } catch {
            assert(store.policyCommitments(KEY) == bytes32(0));
        }
    }

    function check_staleRootReverts(uint256 age) public {
        vm.assume(age > store.MAX_ROOT_AGE());
        vm.assume(age < 10_000);
        uint256 root = store.currentRoot();
        store.set(KEY, NEXT, 0, hex"01");
        vm.roll(vm.getBlockNumber() + age);
        try store.requireRecentRoot(root) {
            assert(false);
        } catch {}
    }

    function check_nonceIncrements() public {
        store.set(KEY, NEXT, 0, hex"01");
        assert(store.nonces(KEY) == 1);
        store.set(KEY, NEXT2, 0, hex"01");
        assert(store.nonces(KEY) == 2);
    }

    function check_rootValidAtAge64AndStaleAt65() public {
        uint256 root = store.currentRoot();
        store.set(KEY, NEXT, 0, hex"01");
        uint256 replacedAt = store.replacedAt(root);
        vm.roll(replacedAt + 64);
        store.requireRecentRoot(root);
        vm.roll(replacedAt + 65);
        try store.requireRecentRoot(root) {
            assert(false);
        } catch {}
    }

    function check_replayReverts() public {
        SighashVerifier binding = new SighashVerifier();
        PolicyStore local = new PolicyStore(binding);
        bytes32 sph = Encoding.senderPolicyHash(bytes32(uint256(7)), KEY);
        StealthAccount shell = new StealthAccount(local, binding, address(new AccountLogic()), sph);
        AccountLogic account = AccountLogic(payable(address(shell)));
        uint64 expiry = type(uint64).max;
        binding.bind(_spendSighash(address(account), address(0xBEEF), 0, expiry));
        vm.deal(address(account), 1 ether);
        uint256 root = local.currentRoot();
        account.spend(address(0xBEEF), 1, "", address(0), 0, expiry, root, hex"01");
        assert(account.nonce() == 1);
        try account.spend(address(0xBEEF), 1, "", address(0), 0, expiry, root, hex"01") {
            assert(false);
        } catch {
            assert(account.nonce() == 1);
        }
    }

    function check_sighashBindsRecipient() public {
        SighashVerifier binding = new SighashVerifier();
        PolicyStore local = new PolicyStore(binding);
        bytes32 sph = Encoding.senderPolicyHash(bytes32(uint256(7)), KEY);
        StealthAccount shell = new StealthAccount(local, binding, address(new AccountLogic()), sph);
        AccountLogic account = AccountLogic(payable(address(shell)));
        uint64 expiry = type(uint64).max;
        binding.bind(_spendSighash(address(account), address(0xBEEF), 0, expiry));
        vm.deal(address(account), 1 ether);
        uint256 root = local.currentRoot();
        try account.spend(address(0xB0B), 1, "", address(0), 0, expiry, root, hex"01") {
            assert(false);
        } catch {
            assert(account.nonce() == 0);
        }
        account.spend(address(0xBEEF), 1, "", address(0), 0, expiry, root, hex"01");
        assert(account.nonce() == 1);
    }

    function check_unknownVerifierReverts() public {
        HalmosVerifier other = new HalmosVerifier();
        try store.setWithVerifier(KEY, NEXT, 0, other, hex"01") {
            assert(false);
        } catch {
            assert(store.policyCommitments(KEY) == bytes32(0));
        }
    }

    function check_upgradeDelayReverts() public {
        (AccountLogic account, LevelVerifier localVerifier, PolicyStore local, AccountLogicV2 nextLogic) = _upgradeAccount();
        uint256 root = local.currentRoot();
        _schedule(account, localVerifier, nextLogic, root);
        _bindExecute(account, localVerifier, root);
        try account.executeUpgrade(root, type(uint64).max, hex"01", hex"01") {
            assert(false);
        } catch {
            assert(account.upgradePending());
        }
    }

    function check_scheduleRequiresCurrentRoot() public {
        (AccountLogic account, LevelVerifier localVerifier, PolicyStore local, AccountLogicV2 nextLogic) = _upgradeAccount();
        uint256 oldRoot = local.currentRoot();
        localVerifier.bind(Encoding.updateSighash(block.chainid, address(local), KEY, 0, NEXT), 1);
        local.set(KEY, NEXT, 0, hex"01");
        localVerifier.bind(_scheduleHash(account, nextLogic, localVerifier, oldRoot), 1);
        try account.scheduleUpgrade(address(nextLogic), localVerifier, oldRoot, type(uint64).max, block.number + 200, hex"01") {
            assert(false);
        } catch {
            assert(!account.upgradePending());
        }
    }

    function check_executeUsesCurrentVerifier() public {
        (AccountLogic account, LevelVerifier localVerifier, PolicyStore local, AccountLogicV2 nextLogic) = _upgradeAccount();
        AcceptAllVerifier pending = new AcceptAllVerifier();
        uint256 root = local.currentRoot();
        uint256 pendingExpiry = block.number + 200;
        localVerifier.bind(
            Encoding.scheduleSighash(
                block.chainid,
                address(account),
                address(nextLogic),
                address(nextLogic).codehash,
                address(pending),
                address(pending).codehash,
                bytes32(root),
                0,
                type(uint64).max,
                pendingExpiry
            ),
            1
        );
        account.scheduleUpgrade(address(nextLogic), pending, root, type(uint64).max, pendingExpiry, hex"01");
        vm.roll(block.number + local.MAX_ROOT_AGE() + 1);
        localVerifier.bind(bytes32(uint256(0xdead)), 1);
        try account.executeUpgrade(root, type(uint64).max, hex"01", hex"01") {
            assert(false);
        } catch {
            assert(account.upgradePending());
        }
    }

    function check_pendingExpiryReverts() public {
        (AccountLogic account, LevelVerifier localVerifier, PolicyStore local, AccountLogicV2 nextLogic) = _upgradeAccount();
        uint256 root = local.currentRoot();
        _schedule(account, localVerifier, nextLogic, root);
        vm.roll(account.pendingExpiryBlock() + 1);
        _bindExecute(account, localVerifier, root);
        try account.executeUpgrade(root, type(uint64).max, hex"01", hex"01") {
            assert(false);
        } catch {
            assert(account.upgradePending());
        }
    }

    function check_verifierCodeHashRechecked() public {
        (AccountLogic account, LevelVerifier localVerifier, PolicyStore local, AccountLogicV2 nextLogic) = _upgradeAccount();
        uint256 root = local.currentRoot();
        _schedule(account, localVerifier, nextLogic, root);
        AcceptAllVerifier other = new AcceptAllVerifier();
        vm.store(address(account), bytes32(uint256(7)), bytes32(uint256(uint160(address(other)))));
        vm.roll(block.number + local.MAX_ROOT_AGE() + 1);
        _bindExecute(account, localVerifier, root);
        try account.executeUpgrade(root, type(uint64).max, hex"01", hex"01") {
            assert(false);
        } catch {
            assert(account.implementation() != address(nextLogic));
        }
    }

    function check_selfCallRejected() public {
        (AccountLogic account, LevelVerifier localVerifier, PolicyStore local,) = _upgradeAccount();
        uint256 root = local.currentRoot();
        uint64 expiry = type(uint64).max;
        localVerifier.bind(
            Encoding.spendSighash(
                block.chainid, address(account), address(account), 0, keccak256(""), 0, address(0), 0, expiry
            ),
            0
        );
        try account.spend(address(account), 0, "", address(0), 0, expiry, root, hex"01") {
            assert(false);
        } catch {
            assert(account.nonce() == 0);
        }
    }

    function _upgradeAccount()
        internal
        returns (AccountLogic account, LevelVerifier localVerifier, PolicyStore local, AccountLogicV2 nextLogic)
    {
        localVerifier = new LevelVerifier();
        local = new PolicyStore(localVerifier);
        AccountLogic localLogic = new AccountLogic();
        nextLogic = new AccountLogicV2();
        bytes32 sph = Encoding.senderPolicyHash(bytes32(uint256(7)), KEY);
        StealthAccount shell = new StealthAccount(local, localVerifier, address(localLogic), sph);
        account = AccountLogic(payable(address(shell)));
    }

    function _schedule(AccountLogic account, LevelVerifier localVerifier, AccountLogicV2 nextLogic, uint256 root) internal {
        localVerifier.bind(_scheduleHash(account, nextLogic, localVerifier, root), 1);
        account.scheduleUpgrade(address(nextLogic), localVerifier, root, type(uint64).max, block.number + 200, hex"01");
    }

    function _scheduleHash(AccountLogic account, AccountLogicV2 nextLogic, LevelVerifier localVerifier, uint256 root)
        internal
        view
        returns (bytes32)
    {
        return Encoding.scheduleSighash(
            block.chainid,
            address(account),
            address(nextLogic),
            address(nextLogic).codehash,
            address(localVerifier),
            address(localVerifier).codehash,
            bytes32(root),
            account.upgradeNonce(),
            type(uint64).max,
            block.number + 200
        );
    }

    function _bindExecute(AccountLogic account, LevelVerifier localVerifier, uint256 root) internal {
        localVerifier.bind(
            Encoding.executeSighash(
                block.chainid,
                address(account),
                account.pendingImplementation(),
                account.pendingCodeHash(),
                address(account.pendingVerifier()),
                account.pendingVerifierCodeHash(),
                account.pendingCitedBlock(),
                bytes32(root),
                account.upgradeNonce(),
                type(uint64).max
            ),
            1
        );
    }

    function _spendSighash(address account, address recipient, uint64 nonce, uint64 expiry)
        internal
        view
        returns (bytes32)
    {
        return Encoding.spendSighash(
            block.chainid, account, recipient, 1, keccak256(""), nonce, address(0), 0, expiry
        );
    }
}
