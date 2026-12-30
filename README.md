# Private account upgrades

Research prototype of a private upgrade for stealth accounts controlled by a shared policy.
An account can schedule a new logic contract and a new proof verifier, wait out the root window, and execute the upgrade with a second zero-knowledge proof.
The policy location stays private.
A spend key cannot schedule, execute, or cancel the upgrade.
If the owner replaces the policy during the delay, the old policy cannot finish the pending upgrade.

This repository reuses the contract, circuit, and proof path from [private-policy-keystore](https://github.com/siriusthemaster/private-policy-keystore).
That reference is the source of the Groth16 statement, the indexed policy tree, and the stealth-account spend path.
This prototype adds the upgrade path and the approval-level change described below.

## Prior discussion

The draft ERC is [ethereum/ERCs pull 2413](https://github.com/ethereum/ERCs/pull/2413), pinned at commit `b17f7a06bac755084d5754d37ee1e22674d8dd0a`.

- KBryan asked whether an upgrade can keep `policy_key` private and still stop a replaced policy during the root window: [comment](https://github.com/ethereum/ERCs/pull/2413#issuecomment-8060330334).
- CruzMolina proposed the two-phase upgrade: [comment](https://github.com/ethereum/ERCs/pull/2413#issuecomment-8076222116).
- douglasborthwick-crypto pointed out that the draft runs upgrades with `is_update = false`, so a spend key can upgrade, and suggested that the account pass the approval level as its own public input: [comment](https://github.com/ethereum/ERCs/pull/2413#issuecomment-8101667712).
- KBryan then tested that correction. With the approval level, `s_2 > s_1 + MAX_ROOT_AGE` is enough against a policy that was already replaced, and the upgrade functions must check the proof themselves: [comment](https://github.com/ethereum/ERCs/pull/2413#issuecomment-8102415555). Those tests are in [KBryan/post-quantum-agent-authority](https://github.com/KBryan/post-quantum-agent-authority/tree/main/frame/geth/erc8580-upgrade). They run the keystore checks in the clear. They do not produce a zero-knowledge proof.

The keystore reference already noted that a new proof system needs a new deployment and new accounts, unless the account itself can change verifier.

## What this prototype adds

- `scheduleUpgrade` stores the new logic, the new verifier, both runtime code hashes, the cited root, and an expiry.
- `executeUpgrade` applies that record only after `MAX_ROOT_AGE` blocks.
- `cancelUpgrade` drops a pending upgrade. Schedule, execute, and cancel each need an update-level proof.
- The account keeps a separate upgrade nonce, so an ordinary spend does not invalidate an upgrade approval.
- Both upgrade proofs set `is_update = 1` themselves. The caller does not supply the flag.
- The circuit accepts `is_update = 1` while the sender policy hash is present, so the upgrade proof can stay on the private path.
- Execution is authorized by the verifier the account currently trusts. If the pending verifier is different, it must also accept a proof of the same statement. That second check is only a liveness check.
- The policy stores one verifier identifier. Both verifier adapters in this prototype return that same identifier. The account chooses which adapter checks a proof, and binds that adapter's code hash when it schedules. Sibling accounts can move to the second adapter one at a time, in any order, without rotating the policy first.

The draft binds the verifier identifier inside the policy and in the proof public inputs.
This prototype keeps that binding.
It stops using the adapter's runtime code hash as the identifier, because rotating that identifier before every account has moved would lock the accounts still on the old adapter.
The code hash is still bound, on the account, in the upgrade record.

The proof is a real hiding Groth16 proof over BLS12-381.
It is not a mock, and it is not a hash-based proof.
A public spend with this verifier is not post-quantum.

## Root freshness

Schedule accepts only the root that is current at that block.

Execution accepts only the root that is current now.
If any policy changes after an execution proof is generated, that proof is rejected.
The pending upgrade stays in place, and the current policy can generate a new proof and retry before the pending upgrade expires.
Spends can still use recent historical roots.
If the store changed after the schedule, a root born at or before the schedule cannot execute, even when that root is still inside the recent window.

An old policy cannot overwrite a pending schedule by citing a stale root.
Schedule rejects any root that is not current.
After the owner replaces the policy, the old policy also cannot open the new commitment.

## Run

Requirements: Go 1.27, Foundry with the Prague hardfork, and Python 3 with `pycryptodome`.

```bash
cd protocol
bash demo.sh
```

The demo builds the prover, runs the local trusted setup if the proving key is missing, starts a local chain, spends from shared-policy accounts, rotates the policy, schedules a private upgrade, shows that a failed execute leaves the pending record in place, executes the upgrade, spends from the upgraded account, spends from a sibling that is still on the first verifier, upgrades that sibling, and rotates the policy once more with the second verifier.

The proving key is about 201 MB and is not stored in git.
A clean checkout regenerates it.
The regenerated verifying key can differ from the committed one, because the local setup is not a ceremony.

## Measurements

Local numbers from this machine are in [protocol/docs/MEASUREMENTS.md](protocol/docs/MEASUREMENTS.md).
They are not mainnet measurements.

## What stays public

A scheduled upgrade is visible on the account that schedules it.
That account's upgrade activity is public even though its policy location stays hidden.
The pending code hash, the pending verifier, and the cited block are stored on the account.

Two accounts of one policy that upgrade in the same short window can be linked by timing.
The proofs do not publish the shared policy, but an observer who sees two schedules, or a rotation followed at once by several upgrades, can group those accounts.
A wallet can reduce that link by not upgrading sibling accounts together, and by not rotating and upgrading in one burst.
This note does not assign a wait time.

The submitter of a schedule or an execute call is public.
A policy rotation is also public, because it is a store update.

## What proofs and tests do not cover

- They do not cover a production trusted setup, toxic-waste deletion, or a multi-party ceremony.
- They do not cover a hash-based verifier. The second verifier is another Groth16 deployment, used to show that the account can change the verifier it calls.
- They do not cover a move to a proof system with a different policy identifier. That change still needs a policy rotation, and accounts that have not moved would need the old identifier to remain acceptable.
- They do not cover Ethereum state-trie proofs, EIP-8141 frames, EIP-8272 recent roots, or EIP-8288 aggregation.
- They do not cover a delay longer than `MAX_ROOT_AGE`. A thief who still holds the update key can schedule, and can also replace the policy. The delay does not stop that thief.
- They do not cover a wallet that upgrades every sibling account in one burst.
- They do not cover a browser wallet. Address derivation in this prototype is a local hash, and the offline test checks that path only.
- They do not cover mainnet deployment, and they do not claim that a public spend with this verifier is post-quantum.
- They do not cover a verifier proxy whose implementation can change while the proxy code hash stays the same.
- Foundry tests that use a binding verifier check contract guards only. The Groth16 verifier is exercised by the smoke test, the proof tests, and the demo.
- Halmos checks the store and account guards with a binding verifier, because the pairing verifier is outside that checker. Each check is repeated with the guard removed and must fail.

## Tests

```bash
cd protocol
bash scripts/test.sh
bash scripts/halmos-mutation.sh
slither contracts --exclude-dependencies
```

`scripts/test.sh` sets the fuzz seed from the commit hash and runs the proof tests one at a time.
Each proof reloads the proving key, so the proof suite is slower than the demo.
Address derivation is checked offline: the test fails if that path opens a socket or writes a file.

## License

MIT. Copyright 2026 Sirius.
