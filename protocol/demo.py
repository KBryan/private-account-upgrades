#!/usr/bin/env python3
"""One-command local demo of a private account upgrade.

Starts anvil and a resident prover, spends from shared-policy accounts with
real Groth16 proofs, schedules an upgrade, shows that a failed execute leaves
the pending record in place, changes the verifier, and spends again.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

from Crypto.Hash import keccak

ROOT = Path(__file__).resolve().parent
KEYS = ROOT / "prover" / "keys"
PPK = Path("/tmp/ppk")
RPC = "http://127.0.0.1:8547"
PROVER = "127.0.0.1:8757"
CHAIN_ID = 31337

DEPLOYER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
DEPLOYER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
RELAYER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
RELAYER_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
RECIPIENT = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"


def k(data: bytes) -> bytes:
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def run(cmd, **kw):
    return subprocess.check_output(cmd, text=True, **kw).strip()


def cast(*args):
    return run(["cast", *args, "--rpc-url", RPC])


def cast_int(text: str) -> int:
    token = text.strip().split()[0]
    return int(token, 0)


def send(frm_key, to, sig, *args):
    return run([
        "cast", "send", to, sig, *args,
        "--rpc-url", RPC, "--private-key", frm_key, "--json",
    ])


def ppk_json(*args):
    env = os.environ.copy()
    env["PPK_KEYS"] = str(KEYS)
    out = subprocess.check_output([str(PPK), *args], env=env, text=True)
    line = [ln for ln in out.splitlines() if ln.startswith("{")][-1]
    return json.loads(line)


def policy_key_of(secret: bytes, policy: bytes) -> bytes:
    return k(secret + k(policy))


def salt_of(secret: bytes, index: int) -> bytes:
    return k(secret + index.to_bytes(8, "big"))


def sender_commitment_addr(addr: str) -> bytes:
    return k(CHAIN_ID.to_bytes(8, "big") + bytes.fromhex(addr[2:]))


def spend_sighash(account, recipient, amount, data, nonce, fee_recipient, fee_amount, expiry) -> bytes:
    return k(
        b"PPK_SPEND_V2".ljust(32, b"\x00")
        + CHAIN_ID.to_bytes(8, "big")
        + bytes.fromhex(account[2:])
        + bytes.fromhex(recipient[2:])
        + amount.to_bytes(32, "big")
        + k(data)
        + nonce.to_bytes(8, "big")
        + bytes.fromhex(fee_recipient[2:])
        + fee_amount.to_bytes(32, "big")
        + expiry.to_bytes(8, "big")
    )


def update_sighash(store, policy_key, nonce, new_commitment) -> bytes:
    return k(
        CHAIN_ID.to_bytes(8, "big")
        + bytes.fromhex(store[2:])
        + policy_key
        + nonce.to_bytes(8, "big")
        + new_commitment
    )


def schedule_sighash(
    account,
    implementation: str,
    code_hash: bytes,
    new_verifier: str,
    verifier_code_hash: bytes,
    root: int,
    upgrade_nonce: int,
    approval_expiry: int,
    pending_expiry: int,
) -> bytes:
    return k(
        b"PPK_UPGRADE_SCHEDULE_V2".ljust(32, b"\x00")
        + CHAIN_ID.to_bytes(8, "big")
        + bytes.fromhex(account[2:])
        + bytes.fromhex(implementation[2:])
        + code_hash
        + bytes.fromhex(new_verifier[2:])
        + verifier_code_hash
        + root.to_bytes(32, "big")
        + upgrade_nonce.to_bytes(8, "big")
        + approval_expiry.to_bytes(8, "big")
        + pending_expiry.to_bytes(8, "big")
    )


def execute_sighash(
    account,
    implementation: str,
    code_hash: bytes,
    pending_verifier: str,
    verifier_code_hash: bytes,
    cited_block: int,
    root: int,
    upgrade_nonce: int,
    approval_expiry: int,
) -> bytes:
    return k(
        b"PPK_UPGRADE_EXECUTE_V2".ljust(32, b"\x00")
        + CHAIN_ID.to_bytes(8, "big")
        + bytes.fromhex(account[2:])
        + bytes.fromhex(implementation[2:])
        + code_hash
        + bytes.fromhex(pending_verifier[2:])
        + verifier_code_hash
        + cited_block.to_bytes(8, "big")
        + root.to_bytes(32, "big")
        + upgrade_nonce.to_bytes(8, "big")
        + approval_expiry.to_bytes(8, "big")
    )


class Demo:
    def __init__(self):
        self.ops = []
        self.measurements = {}
        self.verifier_id = b""

    def keygen(self):
        return ppk_json("keygen")

    def sign(self, secret_hex, sender: bytes, sighash: bytes) -> str:
        path = Path("/tmp/ppk-sign.json")
        path.write_text(json.dumps({
            "secret": secret_hex,
            "sender": sender.hex(),
            "sighash": sighash.hex(),
        }))
        return ppk_json("sign", str(path))["signature"]

    def merkle(self, policy_key: bytes):
        req = {"ops": self.ops, "policyKey": policy_key.hex()}
        path = Path("/tmp/ppk-merkle.json")
        path.write_text(json.dumps(req))
        return ppk_json("merkle", str(path))

    def prove(self, req: dict) -> dict:
        payload = json.dumps(req).encode() + b"\n"
        started = time.time()
        host, port = PROVER.split(":")
        with socket.create_connection((host, int(port)), timeout=180) as sock:
            sock.sendall(payload)
            data = b""
            while not data.endswith(b"\n"):
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        wall = time.time() - started
        proof = json.loads(data)
        if "error" in proof:
            raise RuntimeError(proof["error"])
        proof["wallSeconds"] = wall
        return proof

    def encode_policy(self, spend, update, guardians, spend_t, update_t, guard_t, kind):
        policy = bytearray(328)
        policy[0] = 1
        policy[1] = kind
        policy[2] = spend_t
        policy[3] = update_t
        policy[4] = guard_t
        policy[5] = len(spend)
        policy[6] = len(update)
        policy[7] = len(guardians)
        for i, key in enumerate(spend):
            policy[8 + i * 32: 40 + i * 32] = bytes.fromhex(key["public"])
        for i, key in enumerate(update):
            policy[104 + i * 32: 136 + i * 32] = bytes.fromhex(key["public"])
        for i, key in enumerate(guardians):
            policy[200 + i * 32: 232 + i * 32] = bytes.fromhex(key["public"])
        policy[296:328] = self.verifier_id
        return bytes(policy)

    def signatures(self, keys, used, sender, sighash):
        sigs = []
        flags = []
        for i in range(3):
            if i < used:
                sigs.append(self.sign(keys[i]["secret"], sender, sighash))
                flags.append(1)
            else:
                sigs.append("")
                flags.append(0)
        return sigs, flags

    def request(self, secret, salt, policy_key, policy, stored, sender, sighash, root, sph, public_path, present, is_update, recovery, sigs, used):
        return {
            "secret": secret.hex(),
            "salt": salt.hex(),
            "policyKey": policy_key.hex(),
            "policy": policy.hex(),
            "stored": stored.hex(),
            "senderCommitment": sender.hex(),
            "sighash": sighash.hex(),
            "root": f"{root:064x}" if isinstance(root, int) else root.hex(),
            "senderPolicyHash": sph.hex(),
            "policyKeyPublic": policy_key.hex() if public_path else "00" * 32,
            "policyHashPublic": stored.hex() if public_path else "00" * 32,
            "verifierId": self.verifier_id.hex(),
            "senderPolicyPresent": present,
            "publicPath": public_path,
            "isUpdate": is_update,
            "recovery": recovery,
            "authUsed": used,
            "authSig": sigs,
            "treeOps": self.ops,
        }


def start_anvil():
    proc = subprocess.Popen(
        ["anvil", "--port", "8547", "--hardfork", "prague", "--chain-id", str(CHAIN_ID)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(50):
        try:
            cast("chain-id")
            return proc
        except subprocess.CalledProcessError:
            time.sleep(0.1)
    raise RuntimeError("anvil did not start")


def start_prover():
    env = os.environ.copy()
    env["PPK_KEYS"] = str(KEYS)
    proc = subprocess.Popen(
        [str(PPK), "serve", PROVER],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.time() + 180
    while time.time() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"prover exited: {err}")
        try:
            host, port = PROVER.split(":")
            with socket.create_connection((host, int(port)), timeout=0.2):
                return proc
        except OSError:
            time.sleep(0.2)
    raise RuntimeError("prover did not start")


def deploy(name, *args):
    cmd = ["forge", "create", f"contracts/{name}", "--rpc-url", RPC, "--private-key", DEPLOYER_KEY, "--broadcast", "--json"]
    if args:
        cmd.extend(["--constructor-args", *args])
    out = json.loads(run(cmd, cwd=ROOT))
    return out["deployedTo"]


def expiry_now() -> int:
    return cast_int(cast("block", "--field", "timestamp")) + 3600


def main():
    if not PPK.exists():
        subprocess.check_call(["go", "build", "-o", str(PPK), "./cmd/ppk"], cwd=ROOT / "prover")
    if not (KEYS / "proving.key").exists():
        raise SystemExit("missing proving key; run protocol/prover setup")

    anvil = start_anvil()
    prover = None
    demo = Demo()
    try:
        print("loading prover")
        prover = start_prover()
        print("deploying")
        inner = deploy("verifier/Groth16Verifier.sol:Verifier")
        inner_v2 = deploy("verifier/Groth16VerifierV2.sol:VerifierV2")
        policy_id = cast("codehash", inner)
        verifier = deploy("PolicyVerifier.sol:PolicyVerifier", inner, policy_id)
        verifier_v2 = deploy("PolicyVerifierV2.sol:PolicyVerifierV2", inner_v2, policy_id)
        logic = deploy("AccountLogic.sol:AccountLogic")
        logic_v2 = deploy("AccountLogicV2.sol:AccountLogicV2")
        store = deploy("PolicyStore.sol:PolicyStore", verifier)
        send(DEPLOYER_KEY, store, "allowVerifier(address)", verifier_v2)
        factory = deploy("AccountFactory.sol:AccountFactory", store, verifier, logic)
        demo.verifier_id = bytes.fromhex(cast("call", verifier, "verifierId()(bytes32)")[2:])
        verifier_v2_id = bytes.fromhex(cast("call", verifier_v2, "verifierId()(bytes32)")[2:])
        if demo.verifier_id != verifier_v2_id:
            raise SystemExit("second verifier did not keep the policy identifier")
        if cast("codehash", verifier) == cast("codehash", verifier_v2):
            raise SystemExit("second verifier reused the first runtime code")
        print("policy verifier id", demo.verifier_id.hex())
        print("verifier code hash", cast("codehash", verifier))
        print("verifier v2 code hash", cast("codehash", verifier_v2))

        empty_root = cast_int(cast("call", store, "currentRoot()(uint256)"))
        go_root = int(demo.merkle(b"\x11" * 32)["root"], 16)
        if empty_root != go_root:
            raise SystemExit(f"empty root mismatch contract={empty_root:x} go={go_root:x}")
        print(f"empty tree root matches: {empty_root:064x}")

        secret = bytes([0x11]) * 32
        spend = [demo.keygen() for _ in range(3)]
        update = [demo.keygen() for _ in range(3)]
        guardians = [demo.keygen() for _ in range(3)]
        policy = demo.encode_policy(spend, update, guardians, 2, 2, 2, 1)
        policy_key = policy_key_of(secret, policy)
        print("policy key", policy_key.hex())

        accounts = []
        for index in range(3):
            salt = salt_of(secret, index)
            sph = k(salt + policy_key)
            send(DEPLOYER_KEY, factory, "create(bytes32)", "0x" + sph.hex())
            predicted = cast("call", factory, "predict(bytes32)(address)", "0x" + sph.hex()).split()[0]
            if cast("code", predicted) in ("0x", "0x0"):
                raise SystemExit(f"factory prediction missed for account {index}")
            accounts.append({"index": index, "salt": salt, "sph": sph, "address": predicted})
            run(["cast", "send", predicted, "--value", "1ether", "--rpc-url", RPC, "--private-key", DEPLOYER_KEY])
            print(f"account {index} {predicted} policy hash {sph.hex()}")

        # Private spend. The current root is usable without a checkpoint.
        acct = accounts[0]
        root = cast_int(cast("call", store, "currentRoot()(uint256)"))
        nonce = cast_int(cast("call", acct["address"], "nonce()(uint64)"))
        amount = 10**16
        expiry = expiry_now()
        sighash = spend_sighash(acct["address"], RECIPIENT, amount, b"", nonce, "0x" + "00" * 20, 0, expiry)
        sender = sender_commitment_addr(acct["address"])
        sigs, used = demo.signatures(spend, 2, sender, sighash)
        req = demo.request(
            secret, acct["salt"], policy_key, policy, b"\x00" * 32,
            sender, sighash, root, acct["sph"], 0, 1, 0, 0, sigs, used,
        )
        proof = demo.prove(req)
        demo.measurements["private_spend_0"] = proof
        before = cast_int(cast("balance", RECIPIENT))
        send(
            DEPLOYER_KEY, acct["address"],
            "spend(address,uint256,bytes,address,uint256,uint64,uint256,bytes)",
            RECIPIENT, str(amount), "0x", "0x" + "00" * 20, "0", str(expiry), str(root), "0x" + proof["proofHex"],
        )
        if cast_int(cast("balance", RECIPIENT)) - before != amount:
            raise SystemExit("private spend did not pay the recipient")
        print(f"private spend ok, proof {proof['proofBytes']} bytes, prove {proof['proveMillis']} ms, wall {proof['wallSeconds']:.3f}s")

        # Relayer submits the second spend and receives the bound fee.
        acct = accounts[1]
        root = cast_int(cast("call", store, "currentRoot()(uint256)"))
        nonce = cast_int(cast("call", acct["address"], "nonce()(uint64)"))
        fee = 10**15
        expiry = expiry_now()
        sighash = spend_sighash(acct["address"], RECIPIENT, amount, b"", nonce, RELAYER, fee, expiry)
        sender = sender_commitment_addr(acct["address"])
        sigs, used = demo.signatures(spend, 2, sender, sighash)
        req = demo.request(
            secret, acct["salt"], policy_key, policy, b"\x00" * 32,
            sender, sighash, root, acct["sph"], 0, 1, 0, 0, sigs, used,
        )
        proof = demo.prove(req)
        demo.measurements["relayer_spend"] = proof
        account_before = cast_int(cast("balance", acct["address"]))
        recipient_before = cast_int(cast("balance", RECIPIENT))
        send(
            RELAYER_KEY, acct["address"],
            "spend(address,uint256,bytes,address,uint256,uint64,uint256,bytes)",
            RECIPIENT, str(amount), "0x", RELAYER, str(fee), str(expiry), str(root), "0x" + proof["proofHex"],
        )
        if account_before - cast_int(cast("balance", acct["address"])) != amount + fee:
            raise SystemExit("relayer spend did not charge the account for amount and fee")
        if cast_int(cast("balance", RECIPIENT)) - recipient_before != amount:
            raise SystemExit("relayer spend did not pay the recipient")
        print("relayer spend ok")

        # Reusing the account 0 proof on a sibling fails.
        sibling = accounts[2]
        failed = False
        try:
            send(
                DEPLOYER_KEY, sibling["address"],
                "spend(address,uint256,bytes,address,uint256,uint64,uint256,bytes)",
                RECIPIENT, str(amount), "0x", "0x" + "00" * 20, "0", str(expiry), str(root),
                "0x" + demo.measurements["private_spend_0"]["proofHex"],
            )
        except subprocess.CalledProcessError:
            failed = True
        if not failed:
            raise SystemExit("sibling replay succeeded")
        print("sibling replay rejected")

        pre_rotation_root = cast_int(cast("call", store, "currentRoot()(uint256)"))

        new_spend = [demo.keygen() for _ in range(3)]
        new_update = [demo.keygen() for _ in range(3)]
        new_policy = demo.encode_policy(new_spend, new_update, guardians, 2, 3, 2, 1)
        new_commitment = policy_key_of(secret, new_policy)
        nonce = cast_int(cast("call", store, "nonces(bytes32)(uint64)", "0x" + policy_key.hex()))
        expiry = expiry_now()
        update_hash = update_sighash(store, policy_key, nonce, new_commitment)
        sender = sender_commitment_addr(store)
        sigs, used = demo.signatures(update, 2, sender, update_hash)
        low = demo.merkle(policy_key)["lowIndex"]
        req = demo.request(
            secret, b"\x00" * 32, policy_key, policy, b"\x00" * 32,
            sender, update_hash, 0, b"\x00" * 32, 1, 0, 1, 0, sigs, used,
        )
        proof = demo.prove(req)
        demo.measurements["rotate"] = proof
        send(
            DEPLOYER_KEY, store,
            "set(bytes32,bytes32,uint32,bytes)",
            "0x" + policy_key.hex(), "0x" + new_commitment.hex(), str(low), "0x" + proof["proofHex"],
        )
        demo.ops.append({"key": policy_key.hex(), "value": new_commitment.hex()})
        chain_root = cast_int(cast("call", store, "currentRoot()(uint256)"))
        if chain_root != int(demo.merkle(policy_key)["root"], 16):
            raise SystemExit("tree root diverged after rotation")
        print("rotated policy", new_commitment.hex())

        # The replaced root stays valid through MAX_ROOT_AGE, then expires.
        cast("call", store, "requireRecentRoot(uint256)", str(pre_rotation_root))
        run(["cast", "rpc", "anvil_mine", "65", "--rpc-url", RPC])
        failed = False
        try:
            cast("call", store, "requireRecentRoot(uint256)", str(pre_rotation_root))
        except subprocess.CalledProcessError:
            failed = True
        # cast prints the revert. The demo treats that revert as the expected result.
        if not failed:
            raise SystemExit("replaced root stayed valid past MAX_ROOT_AGE")
        print("replaced root expired after the window")

        acct = accounts[2]
        root = cast_int(cast("call", store, "currentRoot()(uint256)"))
        nonce = cast_int(cast("call", acct["address"], "nonce()(uint64)"))
        expiry = expiry_now()
        sighash = spend_sighash(acct["address"], RECIPIENT, 1, b"", nonce, "0x" + "00" * 20, 0, expiry)
        sender = sender_commitment_addr(acct["address"])
        sigs, used = demo.signatures(spend, 2, sender, sighash)
        req = demo.request(
            secret, acct["salt"], policy_key, policy, new_commitment,
            sender, sighash, root, acct["sph"], 0, 1, 0, 0, sigs, used,
        )
        rejected = False
        try:
            demo.prove(req)
        except Exception:
            rejected = True
        if not rejected:
            raise SystemExit("old policy still proved after rotation")
        print("old policy cannot prove against the rotated commitment")

        amount = 10**15
        sighash = spend_sighash(acct["address"], RECIPIENT, amount, b"", nonce, "0x" + "00" * 20, 0, expiry)
        sigs, used = demo.signatures(new_spend, 2, sender, sighash)
        req = demo.request(
            secret, acct["salt"], policy_key, new_policy, new_commitment,
            sender, sighash, root, acct["sph"], 0, 1, 0, 0, sigs, used,
        )
        proof = demo.prove(req)
        demo.measurements["post_rotate_spend"] = proof
        send(
            DEPLOYER_KEY, acct["address"],
            "spend(address,uint256,bytes,address,uint256,uint64,uint256,bytes)",
            RECIPIENT, str(amount), "0x", "0x" + "00" * 20, "0", str(expiry), str(root), "0x" + proof["proofHex"],
        )
        print("new policy spend ok")

        nonce = cast_int(cast("call", acct["address"], "nonce()(uint64)"))
        expiry = expiry_now()
        sighash = spend_sighash(acct["address"], RECIPIENT, 1, b"", nonce, "0x" + "00" * 20, 0, expiry)
        sigs, used = demo.signatures(new_spend, 2, sender, sighash)
        req = demo.request(
            secret, acct["salt"], policy_key, new_policy, new_commitment,
            sender, sighash, 0, acct["sph"], 1, 1, 0, 0, sigs, used,
        )
        proof = demo.prove(req)
        demo.measurements["escape"] = proof
        send(
            DEPLOYER_KEY, acct["address"],
            "escape(address,uint256,bytes,address,uint256,uint64,bytes32,bytes)",
            RECIPIENT, "1", "0x", "0x" + "00" * 20, "0", str(expiry),
            "0x" + policy_key.hex(), "0x" + proof["proofHex"],
        )
        print("escape hatch ok")

        recovered_spend = [demo.keygen() for _ in range(3)]
        recovered_update = [demo.keygen() for _ in range(3)]
        recovered_policy = demo.encode_policy(recovered_spend, recovered_update, guardians, 2, 2, 2, 1)
        recovered_commitment = policy_key_of(secret, recovered_policy)
        nonce = cast_int(cast("call", store, "nonces(bytes32)(uint64)", "0x" + policy_key.hex()))
        expiry = expiry_now()
        update_hash = update_sighash(store, policy_key, nonce, recovered_commitment)
        sender = sender_commitment_addr(store)
        sigs, used = demo.signatures(guardians, 2, sender, update_hash)
        req = demo.request(
            secret, b"\x00" * 32, policy_key, new_policy, new_commitment,
            sender, update_hash, 0, b"\x00" * 32, 1, 0, 1, 1, sigs, used,
        )
        proof = demo.prove(req)
        demo.measurements["guardian_recovery"] = proof
        send(
            DEPLOYER_KEY, store,
            "set(bytes32,bytes32,uint32,bytes)",
            "0x" + policy_key.hex(), "0x" + recovered_commitment.hex(), "0", "0x" + proof["proofHex"],
        )
        demo.ops[-1] = {"key": policy_key.hex(), "value": recovered_commitment.hex()}
        print("guardian recovery ok")

        # Guardians cannot open the commitment without the location secret.
        bad = demo.request(
            bytes([0x99]) * 32, b"\x00" * 32, policy_key, recovered_policy, recovered_commitment,
            sender, update_hash, 0, b"\x00" * 32, 1, 0, 1, 1, sigs, used,
        )
        rejected = False
        try:
            demo.prove(bad)
        except Exception:
            rejected = True
        if not rejected:
            raise SystemExit("guardian proof succeeded without the location secret")
        print("guardian recovery without the location secret rejected")

        # Private upgrade of account 0 onto logic v2 and verifier v2.
        # The policy keeps the same verifier identifier. The sibling stays on v1.
        acct = accounts[0]
        root = cast_int(cast("call", store, "currentRoot()(uint256)"))
        approval = 2**64 - 1
        block_now = cast_int(cast("block", "latest", "--field", "number"))
        pending_expiry = block_now + 200
        upgrade_nonce = cast_int(cast("call", acct["address"], "upgradeNonce()(uint64)"))
        code_hash = bytes.fromhex(cast("codehash", logic_v2)[2:])
        verifier_v2_hash = bytes.fromhex(cast("codehash", verifier_v2)[2:])
        sighash = schedule_sighash(
            acct["address"], logic_v2, code_hash, verifier_v2, verifier_v2_hash,
            root, upgrade_nonce, approval, pending_expiry,
        )
        sender = sender_commitment_addr(acct["address"])
        stored = bytes.fromhex(cast("call", store, "policyCommitments(bytes32)(bytes32)", "0x" + policy_key.hex())[2:])
        sigs, used = demo.signatures(recovered_update, 2, sender, sighash)
        req = demo.request(
            secret, acct["salt"], policy_key, recovered_policy, stored,
            sender, sighash, root, acct["sph"], 0, 1, 1, 0, sigs, used,
        )
        proof = demo.prove(req)
        demo.measurements["schedule_upgrade"] = proof
        send(
            DEPLOYER_KEY, acct["address"],
            "scheduleUpgrade(address,address,uint256,uint64,uint256,bytes)",
            logic_v2, verifier_v2, str(root), str(approval), str(pending_expiry), "0x" + proof["proofHex"],
        )
        if cast("call", acct["address"], "upgradePending()(bool)").split()[0] != "true":
            raise SystemExit("schedule did not record a pending upgrade")
        cited = cast_int(cast("call", acct["address"], "pendingCitedBlock()(uint256)"))
        print(f"scheduled upgrade at block {cited}, prove {proof['proveMillis']} ms")

        failed = False
        try:
            send(
                DEPLOYER_KEY, acct["address"],
                "executeUpgrade(uint256,uint64,bytes,bytes)",
                str(root), str(approval), "0x" + proof["proofHex"], "0x" + proof["proofHex"],
            )
        except subprocess.CalledProcessError:
            failed = True
        if not failed:
            raise SystemExit("early execute succeeded")
        if cast("call", acct["address"], "upgradePending()(bool)").split()[0] != "true":
            raise SystemExit("failed execute cleared the pending upgrade")
        print("early execute rejected; pending upgrade kept")

        run(["cast", "rpc", "anvil_mine", "65", "--rpc-url", RPC])
        failed = False
        try:
            send(
                DEPLOYER_KEY, acct["address"],
                "executeUpgrade(uint256,uint64,bytes,bytes)",
                str(root), str(approval), "0x" + proof["proofHex"], "0x" + proof["proofHex"],
            )
        except subprocess.CalledProcessError:
            failed = True
        if not failed:
            raise SystemExit("schedule proof executed the upgrade")
        if cast("call", acct["address"], "upgradePending()(bool)").split()[0] != "true":
            raise SystemExit("replayed schedule proof cleared the pending upgrade")
        print("schedule proof replay rejected; pending upgrade kept")

        root = cast_int(cast("call", store, "currentRoot()(uint256)"))
        upgrade_nonce = cast_int(cast("call", acct["address"], "upgradeNonce()(uint64)"))
        pending_impl = cast("call", acct["address"], "pendingImplementation()(address)").split()[0]
        pending_hash = bytes.fromhex(cast("call", acct["address"], "pendingCodeHash()(bytes32)")[2:])
        pending_verifier = cast("call", acct["address"], "pendingVerifier()(address)").split()[0]
        pending_verifier_hash = bytes.fromhex(cast("call", acct["address"], "pendingVerifierCodeHash()(bytes32)")[2:])
        sighash = execute_sighash(
            acct["address"], pending_impl, pending_hash, pending_verifier, pending_verifier_hash,
            cited, root, upgrade_nonce, approval,
        )
        sender = sender_commitment_addr(acct["address"])
        sigs, used = demo.signatures(recovered_update, 2, sender, sighash)
        req = demo.request(
            secret, acct["salt"], policy_key, recovered_policy, stored,
            sender, sighash, root, acct["sph"], 0, 1, 1, 0, sigs, used,
        )
        proof = demo.prove(req)
        demo.measurements["execute_upgrade"] = proof
        send(
            DEPLOYER_KEY, acct["address"],
            "executeUpgrade(uint256,uint64,bytes,bytes)",
            str(root), str(approval), "0x" + proof["proofHex"], "0x" + proof["proofHex"],
        )
        impl = cast("call", acct["address"], "implementation()(address)").split()[0]
        if impl.lower() != logic_v2.lower():
            raise SystemExit(f"upgrade did not install logic v2: {impl}")
        if cast("call", acct["address"], "verifier()(address)").split()[0].lower() != verifier_v2.lower():
            raise SystemExit("upgrade did not install the second verifier")
        version = cast_int(cast("call", acct["address"], "logicVersion()(uint256)"))
        if version != 2:
            raise SystemExit(f"logic version {version}")
        print(f"executed verifier change, prove {proof['proveMillis']} ms")

        nonce = cast_int(cast("call", acct["address"], "nonce()(uint64)"))
        expiry = expiry_now()
        amount = 10**15
        sighash = spend_sighash(acct["address"], RECIPIENT, amount, b"", nonce, "0x" + "00" * 20, 0, expiry)
        sender = sender_commitment_addr(acct["address"])
        sigs, used = demo.signatures(recovered_spend, 2, sender, sighash)
        req = demo.request(
            secret, acct["salt"], policy_key, recovered_policy, recovered_commitment,
            sender, sighash, root, acct["sph"], 0, 1, 0, 0, sigs, used,
        )
        proof = demo.prove(req)
        demo.measurements["spend_after_upgrade"] = proof
        before = cast_int(cast("balance", RECIPIENT))
        send(
            DEPLOYER_KEY, acct["address"],
            "spend(address,uint256,bytes,address,uint256,uint64,uint256,bytes)",
            RECIPIENT, str(amount), "0x", "0x" + "00" * 20, "0", str(expiry), str(root), "0x" + proof["proofHex"],
        )
        if cast_int(cast("balance", RECIPIENT)) - before != amount:
            raise SystemExit("spend after verifier change failed")
        print("spend after verifier change ok")

        sibling = accounts[1]
        if cast("call", sibling["address"], "verifier()(address)").split()[0].lower() != verifier.lower():
            raise SystemExit("sibling left the first verifier too early")
        nonce = cast_int(cast("call", sibling["address"], "nonce()(uint64)"))
        expiry = expiry_now()
        sighash = spend_sighash(sibling["address"], RECIPIENT, amount, b"", nonce, "0x" + "00" * 20, 0, expiry)
        sender = sender_commitment_addr(sibling["address"])
        sigs, used = demo.signatures(recovered_spend, 2, sender, sighash)
        req = demo.request(
            secret, sibling["salt"], policy_key, recovered_policy, recovered_commitment,
            sender, sighash, root, sibling["sph"], 0, 1, 0, 0, sigs, used,
        )
        proof = demo.prove(req)
        demo.measurements["sibling_spend_before_upgrade"] = proof
        before = cast_int(cast("balance", RECIPIENT))
        send(
            DEPLOYER_KEY, sibling["address"],
            "spend(address,uint256,bytes,address,uint256,uint64,uint256,bytes)",
            RECIPIENT, str(amount), "0x", "0x" + "00" * 20, "0", str(expiry), str(root), "0x" + proof["proofHex"],
        )
        if cast_int(cast("balance", RECIPIENT)) - before != amount:
            raise SystemExit("sibling spend on the first verifier failed")
        print("sibling spend on the first verifier ok")

        block_now = cast_int(cast("block", "latest", "--field", "number"))
        pending_expiry = block_now + 200
        upgrade_nonce = cast_int(cast("call", sibling["address"], "upgradeNonce()(uint64)"))
        sighash = schedule_sighash(
            sibling["address"], logic_v2, code_hash, verifier_v2, verifier_v2_hash,
            root, upgrade_nonce, approval, pending_expiry,
        )
        sender = sender_commitment_addr(sibling["address"])
        sigs, used = demo.signatures(recovered_update, 2, sender, sighash)
        req = demo.request(
            secret, sibling["salt"], policy_key, recovered_policy, recovered_commitment,
            sender, sighash, root, sibling["sph"], 0, 1, 1, 0, sigs, used,
        )
        proof = demo.prove(req)
        demo.measurements["sibling_schedule"] = proof
        send(
            DEPLOYER_KEY, sibling["address"],
            "scheduleUpgrade(address,address,uint256,uint64,uint256,bytes)",
            logic_v2, verifier_v2, str(root), str(approval), str(pending_expiry), "0x" + proof["proofHex"],
        )
        cited = cast_int(cast("call", sibling["address"], "pendingCitedBlock()(uint256)"))
        run(["cast", "rpc", "anvil_mine", "65", "--rpc-url", RPC])
        root = cast_int(cast("call", store, "currentRoot()(uint256)"))
        upgrade_nonce = cast_int(cast("call", sibling["address"], "upgradeNonce()(uint64)"))
        pending_impl = cast("call", sibling["address"], "pendingImplementation()(address)").split()[0]
        pending_hash = bytes.fromhex(cast("call", sibling["address"], "pendingCodeHash()(bytes32)")[2:])
        pending_verifier = cast("call", sibling["address"], "pendingVerifier()(address)").split()[0]
        pending_verifier_hash = bytes.fromhex(cast("call", sibling["address"], "pendingVerifierCodeHash()(bytes32)")[2:])
        sighash = execute_sighash(
            sibling["address"], pending_impl, pending_hash, pending_verifier, pending_verifier_hash,
            cited, root, upgrade_nonce, approval,
        )
        sigs, used = demo.signatures(recovered_update, 2, sender, sighash)
        req = demo.request(
            secret, sibling["salt"], policy_key, recovered_policy, recovered_commitment,
            sender, sighash, root, sibling["sph"], 0, 1, 1, 0, sigs, used,
        )
        proof = demo.prove(req)
        demo.measurements["sibling_execute"] = proof
        send(
            DEPLOYER_KEY, sibling["address"],
            "executeUpgrade(uint256,uint64,bytes,bytes)",
            str(root), str(approval), "0x" + proof["proofHex"], "0x" + proof["proofHex"],
        )
        if cast_int(cast("call", sibling["address"], "logicVersion()(uint256)")) != 2:
            raise SystemExit("sibling upgrade did not install logic v2")
        print("sibling migrated after its own delay")

        nonce = cast_int(cast("call", sibling["address"], "nonce()(uint64)"))
        expiry = expiry_now()
        sighash = spend_sighash(sibling["address"], RECIPIENT, amount, b"", nonce, "0x" + "00" * 20, 0, expiry)
        sigs, used = demo.signatures(recovered_spend, 2, sender, sighash)
        req = demo.request(
            secret, sibling["salt"], policy_key, recovered_policy, recovered_commitment,
            sender, sighash, root, sibling["sph"], 0, 1, 0, 0, sigs, used,
        )
        proof = demo.prove(req)
        demo.measurements["sibling_spend_after_upgrade"] = proof
        before = cast_int(cast("balance", RECIPIENT))
        send(
            DEPLOYER_KEY, sibling["address"],
            "spend(address,uint256,bytes,address,uint256,uint64,uint256,bytes)",
            RECIPIENT, str(amount), "0x", "0x" + "00" * 20, "0", str(expiry), str(root), "0x" + proof["proofHex"],
        )
        if cast_int(cast("balance", RECIPIENT)) - before != amount:
            raise SystemExit("sibling spend after upgrade failed")
        print("sibling spend after upgrade ok")

        later_spend = [demo.keygen() for _ in range(3)]
        later_update = [demo.keygen() for _ in range(3)]
        later_policy = demo.encode_policy(later_spend, later_update, guardians, 2, 2, 2, 1)
        later_commitment = policy_key_of(secret, later_policy)
        nonce_store = cast_int(cast("call", store, "nonces(bytes32)(uint64)", "0x" + policy_key.hex()))
        update_hash = update_sighash(store, policy_key, nonce_store, later_commitment)
        sender = sender_commitment_addr(store)
        stored = bytes.fromhex(cast("call", store, "policyCommitments(bytes32)(bytes32)", "0x" + policy_key.hex())[2:])
        sigs, used = demo.signatures(recovered_update, 2, sender, update_hash)
        req = demo.request(
            secret, b"\x00" * 32, policy_key, recovered_policy, stored,
            sender, update_hash, 0, b"\x00" * 32, 1, 0, 1, 0, sigs, used,
        )
        proof = demo.prove(req)
        demo.measurements["rotate_after_verifier_change"] = proof
        low = demo.merkle(policy_key)["lowIndex"]
        send(
            DEPLOYER_KEY, store,
            "setWithVerifier(bytes32,bytes32,uint32,address,bytes)",
            "0x" + policy_key.hex(), "0x" + later_commitment.hex(), str(low), verifier_v2, "0x" + proof["proofHex"],
        )
        demo.ops.append({"key": policy_key.hex(), "value": later_commitment.hex()})
        print("rotated policy with the second verifier")

        pending_salt = salt_of(secret, 3)
        pending_sph = k(pending_salt + policy_key)
        pending = cast("call", factory, "predict(bytes32)(address)", "0x" + pending_sph.hex()).split()[0]
        run(["cast", "send", pending, "--value", "1ether", "--rpc-url", RPC, "--private-key", DEPLOYER_KEY])
        if cast("code", pending) not in ("0x", "0x0"):
            raise SystemExit("counterfactual account was already deployed")

        run(["cast", "rpc", "anvil_mine", "2001", "--rpc-url", RPC])
        for acct in accounts:
            salt = salt_of(secret, acct["index"])
            sph = k(salt + policy_key)
            predicted = cast("call", factory, "predict(bytes32)(address)", "0x" + sph.hex()).split()[0]
            if predicted.lower() != acct["address"].lower():
                raise SystemExit("recovery from keys missed an account")
            if cast("code", predicted) in ("0x", "0x0"):
                raise SystemExit("recovered account has no code")
            if acct["index"] < 2 and cast_int(cast("call", predicted, "logicVersion()(uint256)")) != 2:
                raise SystemExit("recovery missed an upgraded account")
        recovered_pending = cast("call", factory, "predict(bytes32)(address)", "0x" + pending_sph.hex()).split()[0]
        if recovered_pending.lower() != pending.lower():
            raise SystemExit("recovery missed the funded undeployed account")
        if cast("code", recovered_pending) not in ("0x", "0x0"):
            raise SystemExit("undeployed account unexpectedly has code")
        if cast_int(cast("balance", recovered_pending)) != 10**18:
            raise SystemExit("recovery missed the funded undeployed balance")
        foreign = bytes([0x99]) * 32
        foreign_salt = salt_of(foreign, 0)
        foreign_key = policy_key_of(foreign, policy)
        foreign_sph = k(foreign_salt + foreign_key)
        foreign_addr = cast("call", factory, "predict(bytes32)(address)", "0x" + foreign_sph.hex()).split()[0]
        if cast("code", foreign_addr) not in ("0x", "0x0"):
            raise SystemExit("foreign key recovered an account")
        print("key recovery after 2000 blocks ok")

        report = {
            "proofBytes": 576,
            "proofs": {
                name: {
                    "proveMillis": item["proveMillis"],
                    "proofBytes": item["proofBytes"],
                    "wallSeconds": round(item["wallSeconds"], 3),
                }
                for name, item in demo.measurements.items()
            },
        }
        (ROOT / "cache").mkdir(exist_ok=True)
        (ROOT / "cache" / "demo-measurements.json").write_text(json.dumps(report, indent=2))
        print(json.dumps(report, indent=2))
        print("demo complete")
    finally:
        if prover is not None:
            prover.send_signal(signal.SIGTERM)
            prover.wait(timeout=5)
        anvil.send_signal(signal.SIGTERM)
        anvil.wait(timeout=5)


if __name__ == "__main__":
    main()
