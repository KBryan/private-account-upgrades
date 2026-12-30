# Findings

This note covers the private upgrade path in this repository.
The draft ERC is ethereum/ERCs pull 2413 at commit `b17f7a06bac755084d5754d37ee1e22674d8dd0a`.
Measurements are in [MEASUREMENTS.md](MEASUREMENTS.md).

## Design followed here

KBryan asked for an upgrade that keeps `policy_key` private and stops a replaced policy during the root window.
CruzMolina proposed two phases: schedule with a proof at slot `s_1`, then execute with a second proof at slot `s_2 > s_1 + MAX_ROOT_AGE`.
douglasborthwick-crypto showed that the draft approval flag is false for every account call, so a spend key could upgrade, and proposed that the account set the flag itself.
KBryan's geth tests confirmed that correction, and showed that the upgrade functions must verify the proof themselves. A check that only asked whether the account was calling itself still let a spend trigger the upgrade.
Those geth tests used a clear verifier. This prototype repeats the same rules with a hiding Groth16 proof.

The circuit no longer forces `is_update` to equal the absence of the sender policy hash.
A missing sender policy hash is still only valid for a store update on the public path.
A private upgrade keeps the sender policy hash, stays on the private path, and sets `is_update`.
The account writes that flag. The sender does not.

## Execution authority

Execution is authorized by the verifier the account currently trusts, at update level.
A proof under the pending verifier is accepted only as a liveness check, and only when that verifier differs from the current one.
An old policy can schedule a verifier that accepts every proof.
After the owner replaces the policy, that pending verifier still accepts a dummy proof.
Execution still fails, because the current verifier rejects it.
The regression test schedules that always-accept verifier and then replaces the policy.

## What the delay stops

`MAX_ROOT_AGE` is 64 blocks on this local chain.
Execution requires `block.number > pendingCitedBlock + MAX_ROOT_AGE`.

The root rule is:

- schedule only with the root that is current now
- execute with a recent root that is current now, or that was still current after the schedule block

A root replaced in the same block as the schedule does not qualify.
If the store changed after the schedule, a root born at or before the schedule is rejected even when it is still recent.
That extra check matters because a root replaced shortly after the schedule can still be inside the 64-block window when the delay ends.

A policy replaced during the delay cannot prove against a root born after the replacement.
The pending record stays until a later valid execute, a cancel, or a later schedule that cites the current root.
A failed execute does not clear the record, so a stranger cannot grief the upgrade by submitting a bad proof.

An old policy that cites a stale but still recent root cannot overwrite the owner's pending schedule.
Schedule rejects that root because it is not current.
After replacement, the old policy also cannot open the new commitment.

`cancelUpgrade` clears the pending record with an update-level proof from the current verifier.
Upgrade approvals use their own nonce, so a spend during the delay does not invalidate them.
An upgrade approval expires at a timestamp. A pending upgrade expires at a block.

## Verifier change

The draft binds one verifier identifier in the policy and in the proof.
This prototype keeps that binding.
The identifier names the proof system and the setup.
It is not the runtime code hash of the adapter the account currently calls.

Both adapters in this prototype return the same identifier.
Their runtime code hashes differ.
Schedule binds the pending adapter address and its code hash, and execution checks that code hash again.
A verifier with no code is rejected.
Schedule also requires the new adapter to return the same policy identifier as the current adapter.

Sibling accounts can therefore move one at a time.
An account still on the first adapter keeps spending and can still schedule, because the policy identifier did not change.
The test migrates two siblings separately, with spends between the two upgrades.

The store keeps its original verifier for `set`.
`setWithVerifier` checks updates with an allowed verifier. The deployer adds that verifier with `allowVerifier`.
A caller cannot pass a contract that accepts every proof.

The second verifier in this prototype is Groth16 again, with the same circuit and the same local verifying key, and with different runtime code.
It shows that the account can change which verifier it calls.
It does not show a move to a hash-based proof system.

## Account shell

The shell keeps funds and storage.
It exposes no spend or upgrade wrappers. Every call except a plain ether transfer is delegated to the current logic.
A direct call to the logic contract reverts, because that contract has no account storage.
A spend cannot pay the account itself, so it cannot reach the upgrade functions through the payment call.
Spend, escape, schedule, execute, and cancel take a transient reentrancy lock.

The shell and every logic version share `AccountStorage`.
New fields are appended only.
A logic contract must not declare its own storage.

## Timing

The schedule transaction reveals that one account has a pending upgrade.
It does not reveal the policy location.
Sibling accounts that schedule in the same window share that timing.
A rotation is public, and upgrades that follow it immediately are easy to group with it.
Wallets that want to keep sibling accounts apart should not schedule those upgrades together.

## Credit

The keystore statement, tree, and spend path come from https://github.com/siriusthemaster/private-policy-keystore.
The two-phase upgrade is CruzMolina's proposal.
The approval-level correction is from douglasborthwick-crypto and KBryan.
KBryan's clear-verifier tests are the prior check of the timing rules.
