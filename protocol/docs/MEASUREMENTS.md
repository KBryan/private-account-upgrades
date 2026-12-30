# Measurements

These numbers come from the local demo and the Foundry tests on this machine.
They are not mainnet measurements.
The circuit was not changed for this release candidate. The setup numbers below are from the local setup already present for this tree.

## Proof

| Item | Value |
| --- | --- |
| Proof system | Groth16 over BLS12-381 |
| Constraints | 692507 |
| Public inputs | 17 |
| Proof size | 576 bytes |
| Circuit compile | 20.461 s |
| Local setup | 12 min 7.379 s |
| Proving key | 209920031 bytes |
| Constraint system | 64140378 bytes |
| Verifying key | 1552 bytes |
| Groth16 verification gas | 433335 |
| Private account spend gas | 544459 |
| Real policy insert gas | 1987899 |
| Schedule upgrade gas, real proof | 671998 |
| Execute upgrade gas, real proof | 984298 |

Execute gas is higher than schedule gas because execution verifies the current verifier and, when the pending verifier differs, verifies that second proof as a liveness check.

Demo proving times, with the prover already resident:

| Proof | Prove ms | Wall s |
| --- | --- | --- |
| private spend 0 | 22407 | 22.420 |
| relayer spend | 21329 | 21.343 |
| rotation | 24976 | 24.982 |
| spend after rotation | 33688 | 33.701 |
| escape hatch | 20118 | 20.155 |
| guardian recovery | 25993 | 26.007 |
| schedule upgrade | 21280 | 21.288 |
| execute upgrade | 16250 | 16.258 |
| spend after verifier change | 18622 | 18.627 |
| sibling spend on the first verifier | 20766 | 20.773 |
| sibling schedule | 24725 | 24.730 |
| sibling execute | 21655 | 21.662 |
| sibling spend after upgrade | 23146 | 23.151 |
| rotation with the second verifier | 20550 | 20.556 |

The Foundry proof tests reload the proving key for every proof, so they are slower than the demo.
They are run one at a time.

## Demo outcome

The local demo created three accounts under one policy.
Two private spends succeeded, and the second paid a relayer.
A proof from account 0 was rejected by a sibling account.
The policy was rotated, the replaced root expired after the window, and the new policy spent.
The escape hatch and guardian recovery succeeded.
Account 0 then scheduled an upgrade to logic version 2 and the second verifier.
An early execute failed and left the pending record in place.
After 65 blocks the schedule proof still could not execute, and the pending record stayed in place.
The upgrade executed without rotating the policy identifier.
Account 0 spent under the second verifier.
Account 1, still on the first verifier, spent, then scheduled and executed its own upgrade, then spent again.
A later rotation used `setWithVerifier`.
Addresses were recovered from the secret after 2001 further blocks, including the upgraded accounts.

The policy verifier identifier was
`0x130c4970044efcdfebdb5d1e0090e8b5cb10c5e57447a5625d94369cf59a4447`.
The first adapter code hash was
`0xea261e4a7f623360bf504cb4903c67bcb67ac35f78cb595ade160003cfe39735`.
The second adapter code hash was
`0x69151d66f697168ce28ad504f3cdf50dcfb1e9f0bf282f130034d4e1c6c153df`.

## Fork recovery

`protocol/scripts/recovery-fork.sh` repeated the key recovery on a fork of Ethereum mainnet from `https://ethereum.publicnode.com`, pinned at block 26741809.
One account was upgraded with real proofs before the gap.
After 2001 mined blocks, the three deployed accounts, including the upgraded account, and one funded undeployed account were recovered from the secret.
A foreign secret recovered an address with no code.

## Analyzers

Slither analyzed the contracts and reported 51 results.
Each result is triaged below.
No contract logic was changed to silence a report.

| Check | Impact | Where | Triage |
| --- | --- | --- | --- |
| arbitrary-send-eth | High | AccountLogic._pay | Expected. The spend proof names the recipient. The account rejects a payment to itself. |
| arbitrary-send-eth | High | AccountLogic._payFee | Expected. The spend proof names the fee recipient. A zero fee skips the call. |
| incorrect-exp | High | PolicyStore._writeLeaf | False positive. The operator is xor in the Merkle sibling step, not exponentiation. |
| uninitialized-state | High | AccountStorage.store | False positive. The shell constructor writes the field. Logic reads it by delegatecall. |
| uninitialized-state | High | AccountStorage.senderPolicyHash | False positive. The shell constructor writes the field. |
| incorrect-equality | Medium | PolicyStore.requireRecentRoot | Expected. A current root has a zero replacement block, and that exact value is the current-root case. |
| locked-ether | Medium | StealthAccount | False positive. Ether leaves through the delegated spend and escape calls. |
| missing-zero-check | Low | AccountFactory.createAndSpend recipient | Accepted. A zero recipient is the caller's choice, and the spend proof binds it. |
| missing-zero-check | Low | AccountFactory constructor implementation | Accepted. A zero implementation fails when the shell is deployed. |
| missing-zero-check | Low | AccountFactory.createAndSpend feeRecipient | Accepted. The account rejects a nonzero fee with a zero fee recipient. |
| timestamp | Low | AccountLogic.scheduleUpgrade | Expected. The approval expiry is a timestamp chosen by the owner. |
| timestamp | Low | AccountLogic.executeUpgrade | Expected. The same approval expiry is checked again at execution. |
| timestamp | Low | AccountLogic.cancelUpgrade | Expected. Cancel uses the same approval expiry. |
| timestamp | Low | AccountLogic._authorizeSpend | Expected. Spend and escape approvals expire at a timestamp. |
| assembly | Informational | Groth16Verifier and Groth16VerifierV2, 12 reports | Expected. The generated verifier uses assembly for the pairing path. |
| assembly | Informational | StealthAccount.fallback | Expected. The shell delegatecalls the current logic. |
| low-level-calls | Informational | AccountLogic._pay | Expected. The payment must forward calldata and check success. |
| low-level-calls | Informational | AccountLogic._payFee | Expected. The fee payment checks success. |
| low-level-calls | Informational | AccountFactory.createAndSpend | Expected. The factory calls the new shell and reverts if the spend fails. |
| too-many-digits | Informational | Groth16Verifier | Expected. The generated field constants are long literals. |
| too-many-digits | Informational | Groth16VerifierV2 | Expected. Same generated constants. |
| too-many-digits | Informational | Poseidon2Compress | Expected. The Poseidon2 constants are long literals. |
| unused-state | Informational | Verifier.PRECOMPILE_MODEXP | Accepted. The generated verifier keeps the precompile constant. |
| unused-state | Informational | VerifierV2.PRECOMPILE_MODEXP | Accepted. Same generated constant. |
| constable-states | Optimization | AccountStorage, 12 reports | False positive. The shell writes these fields, and logic updates them by delegatecall. |
| immutable-states | Optimization | AccountStorage store, verifier, implementation, senderPolicyHash | False positive. Verifier and implementation change on upgrade. The others are written by the shell constructor, which Slither does not treat as the logic contract's constructor. |

The assembly count is 12 verifier reports plus the shell fallback, matching the informational assembly rows above.
