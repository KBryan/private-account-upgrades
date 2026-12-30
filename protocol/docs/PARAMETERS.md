# Parameters

This prototype follows draft ERC Private Policy Keystore at commit `b17f7a06bac755084d5754d37ee1e22674d8dd0a`, and the upgrade discussion on that pull request.
Where the draft leaves a value open, this file records the choice.

## Inherited choices

The proof system, policy encoding, salt, sender commitment, update sighash, indexed tree, and `MAX_ROOT_AGE` of 64 blocks are the choices of the keystore reference this prototype reuses.
The proof is Groth16 over BLS12-381.
It is hiding.
It is not BN254, and it is not hash-based.

`MAX_ROOT_AGE` counts blocks.
Block number stands in for slot.

## Approval level

The draft sets `is_update` exactly when the sender policy hash is absent.
This prototype lets the calling contract set `is_update`.

| Call | Sender policy hash | Path | `is_update` |
| --- | --- | --- | --- |
| spend | present | private | 0 |
| escape hatch | present | public | 0 |
| store update | absent | public | 1 |
| schedule, execute, or cancel | present | private | 1 |

A missing sender policy hash still requires `is_update = 1` and the public path.
A spend proof therefore cannot satisfy an upgrade call, because the account sets `is_update = 1` and recomputes the sighash.

## Upgrade sighashes

Schedule:

`keccak256("PPK_UPGRADE_SCHEDULE_V2" || bytes8(chainid) || account || newImplementation || codeHash || newVerifier || verifierCodeHash || root || bytes8(upgradeNonce) || bytes8(approvalExpiry) || bytes8(pendingExpiryBlock))`

Execute:

`keccak256("PPK_UPGRADE_EXECUTE_V2" || bytes8(chainid) || account || pendingImplementation || codeHash || pendingVerifier || verifierCodeHash || bytes8(citedBlock) || root || bytes8(upgradeNonce) || bytes8(approvalExpiry))`

Cancel:

`keccak256("PPK_UPGRADE_CANCEL_V2" || bytes8(chainid) || account || codeHash || pendingVerifier || bytes8(citedBlock) || bytes8(upgradeNonce) || bytes8(approvalExpiry))`

The domain strings differ, so a schedule proof cannot be replayed as an execute proof.
The upgrade nonce increments after a successful schedule, execute, or cancel.
The spend nonce is separate.

`approvalExpiry` is a timestamp.
`pendingExpiryBlock` must be greater than the schedule block plus 64, and at most 256 blocks after the schedule.

## Delay and roots

`scheduleUpgrade` stores:

- the pending logic address and its runtime code hash
- the pending verifier address and its runtime code hash
- the schedule block, which is the cited slot on this local chain
- the cited root
- the pending expiry block

Schedule requires the cited root to be current.

`executeUpgrade` requires the current block to be greater than the schedule block plus 64.
The execute root must be recent.
It must be current now, or it must have stayed current after the schedule block.
A root replaced in the schedule block fails that test.
If any store write happened after the schedule block, a root born at or before the schedule cannot execute.

## Verifier identifier

The policy identifier is the runtime code hash of the first generated Groth16 verifier for this setup.
Both adapters are constructed with that identifier and return it from `verifierId`.
The second generated verifier contains the same verifying key and an extra constant, so its own code hash differs.
The account binds the adapter code hash in the upgrade record.
An upgrade does not require the policy to name a new identifier.

`setWithVerifier` checks updates with an allowed verifier. The deployer adds that verifier with `allowVerifier`.

## Account layout

The deployed account is a shell.
It holds funds, the policy hash, the spend nonce, the upgrade nonce, the current logic, the current verifier, and the pending upgrade.
Logic runs by delegatecall.
The shell and every logic version must keep `AccountStorage` identical.
New fields are appended only.
The reentrancy lock is transient and is not part of that layout.

`AccountLogic` is version 1.
`AccountLogicV2` is version 2 and is the upgrade target in the demo.
A direct call to either logic contract reverts.
