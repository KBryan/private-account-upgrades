#!/usr/bin/env bash
# Recover CREATE2 accounts from the secret after 2000 blocks on a mainnet fork.
# One account is upgraded with real proofs before the gap, and recovery must find it.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/usr/local/go/bin:${HOME}/.foundry/bin:${PATH}"
export PPK_KEYS="${PPK_KEYS:-$(pwd)/prover/keys}"
RPC_FORK="${MAINNET_RPC:-https://ethereum.publicnode.com}"
FORK_BLOCK="${FORK_BLOCK:-$(cast block-number --rpc-url "$RPC_FORK")}"
PORT=8548
LOCAL="http://127.0.0.1:${PORT}"
KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80

bash scripts/bootstrap.sh >/dev/null

anvil --port "$PORT" --hardfork prague --fork-url "$RPC_FORK" --fork-block-number "$FORK_BLOCK" --retries 8 --fork-retry-backoff 1000 >/tmp/ppk-fork-anvil.log 2>&1 &
ANVIL_PID=$!
cleanup() { kill "$ANVIL_PID" >/dev/null 2>&1 || true; }
trap cleanup EXIT

for _ in $(seq 1 60); do
  if cast chain-id --rpc-url "$LOCAL" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
CHAIN_ID=$(cast chain-id --rpc-url "$LOCAL")

INNER=$(forge create contracts/verifier/Groth16Verifier.sol:Verifier --rpc-url "$LOCAL" --private-key "$KEY" --broadcast --json | python3 -c "import sys,json; print(json.load(sys.stdin)['deployedTo'])")
POLICY_ID=$(cast codehash "$INNER" --rpc-url "$LOCAL")
VERIFIER=$(forge create contracts/PolicyVerifier.sol:PolicyVerifier --rpc-url "$LOCAL" --private-key "$KEY" --broadcast --json --constructor-args "$INNER" "$POLICY_ID" | python3 -c "import sys,json; print(json.load(sys.stdin)['deployedTo'])")
STORE=$(forge create contracts/PolicyStore.sol:PolicyStore --rpc-url "$LOCAL" --private-key "$KEY" --broadcast --json --constructor-args "$VERIFIER" | python3 -c "import sys,json; print(json.load(sys.stdin)['deployedTo'])")
LOGIC=$(forge create contracts/AccountLogic.sol:AccountLogic --rpc-url "$LOCAL" --private-key "$KEY" --broadcast --json | python3 -c "import sys,json; print(json.load(sys.stdin)['deployedTo'])")
LOGIC_V2=$(forge create contracts/AccountLogicV2.sol:AccountLogicV2 --rpc-url "$LOCAL" --private-key "$KEY" --broadcast --json | python3 -c "import sys,json; print(json.load(sys.stdin)['deployedTo'])")
FACTORY=$(forge create contracts/AccountFactory.sol:AccountFactory --rpc-url "$LOCAL" --private-key "$KEY" --broadcast --json --constructor-args "$STORE" "$VERIFIER" "$LOGIC" | python3 -c "import sys,json; print(json.load(sys.stdin)['deployedTo'])")

python3 - "$FACTORY" "$LOCAL" "$KEY" "$RPC_FORK" "$LOGIC_V2" "$VERIFIER" "$STORE" "$CHAIN_ID" "$POLICY_ID" "$FORK_BLOCK" << 'PY'
import json, subprocess, sys
from pathlib import Path
from Crypto.Hash import keccak

factory, rpc, key, fork, logic_v2, verifier, store, chain_id, policy_id, fork_block = sys.argv[1:]
chain_id = int(chain_id)
policy_id = bytes.fromhex(policy_id[2:])

def k(data):
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()

def run(cmd):
    return subprocess.check_output(cmd, text=True).strip()

def ppk(*args):
    out = subprocess.check_output(["/tmp/ppk", *args], text=True)
    line = [ln for ln in out.splitlines() if ln.startswith("{")][-1]
    return json.loads(line)

def sign(secret_hex, sender, sighash):
    path = Path("/tmp/ppk-fork-sign.json")
    path.write_text(json.dumps({"secret": secret_hex, "sender": sender.hex(), "sighash": sighash.hex()}))
    return ppk("sign", str(path))["signature"]

def prove(req):
    path = Path("/tmp/ppk-fork-prove.json")
    path.write_text(json.dumps(req))
    return ppk("prove", str(path))

secret = bytes([0x11]) * 32
spend = [ppk("keygen") for _ in range(3)]
update = [ppk("keygen") for _ in range(3)]
guardians = [ppk("keygen") for _ in range(3)]
policy = bytearray(328)
policy[0] = 1
policy[1] = 1
policy[2] = 2
policy[3] = 2
policy[4] = 2
policy[5] = 3
policy[6] = 3
policy[7] = 3
for i, item in enumerate(spend):
    policy[8 + i * 32: 40 + i * 32] = bytes.fromhex(item["public"])
for i, item in enumerate(update):
    policy[104 + i * 32: 136 + i * 32] = bytes.fromhex(item["public"])
for i, item in enumerate(guardians):
    policy[200 + i * 32: 232 + i * 32] = bytes.fromhex(item["public"])
policy[296:328] = policy_id
policy = bytes(policy)
policy_key = k(secret + k(policy))

created = []
salts = []
sphs = []
for index in range(3):
    salt = k(secret + index.to_bytes(8, "big"))
    sph = k(salt + policy_key)
    run(["cast", "send", factory, "create(bytes32)", "0x" + sph.hex(), "--rpc-url", rpc, "--private-key", key])
    predicted = run(["cast", "call", factory, "predict(bytes32)(address)", "0x" + sph.hex(), "--rpc-url", rpc]).split()[0]
    created.append(predicted)
    salts.append(salt)
    sphs.append(sph)

pending_salt = k(secret + (3).to_bytes(8, "big"))
pending_sph = k(pending_salt + policy_key)
pending = run(["cast", "call", factory, "predict(bytes32)(address)", "0x" + pending_sph.hex(), "--rpc-url", rpc]).split()[0]
run(["cast", "send", pending, "--value", "1ether", "--rpc-url", rpc, "--private-key", key])
if run(["cast", "code", pending, "--rpc-url", rpc]) not in ("0x", "0x0"):
    raise SystemExit("counterfactual account was already deployed")

def upgrade_proof(account, salt, sph, sighash, root):
    sender = k(chain_id.to_bytes(8, "big") + bytes.fromhex(account[2:]))
    sigs = [sign(update[0]["secret"], sender, sighash), sign(update[1]["secret"], sender, sighash), ""]
    req = {
        "secret": secret.hex(),
        "salt": salt.hex(),
        "policyKey": policy_key.hex(),
        "policy": policy.hex(),
        "stored": "00" * 32,
        "senderCommitment": sender.hex(),
        "sighash": sighash.hex(),
        "root": f"{int(root):064x}",
        "senderPolicyHash": sph.hex(),
        "policyKeyPublic": "00" * 32,
        "policyHashPublic": "00" * 32,
        "verifierId": policy_id.hex(),
        "senderPolicyPresent": 1,
        "publicPath": 0,
        "isUpdate": 1,
        "recovery": 0,
        "authUsed": [1, 1, 0],
        "authSig": sigs,
        "treeOps": [],
    }
    return prove(req)["proofHex"].removeprefix("0x")

account = created[0]
root = run(["cast", "call", store, "currentRoot()(uint256)", "--rpc-url", rpc]).split()[0]
block_now = int(run(["cast", "block", "latest", "--field", "number", "--rpc-url", rpc]).split()[0])
approval = 2**64 - 1
pending_expiry = block_now + 200
code_hash = bytes.fromhex(run(["cast", "codehash", logic_v2, "--rpc-url", rpc])[2:])
verifier_hash = bytes.fromhex(run(["cast", "codehash", verifier, "--rpc-url", rpc])[2:])
schedule = k(
    b"PPK_UPGRADE_SCHEDULE_V2".ljust(32, b"\x00")
    + chain_id.to_bytes(8, "big")
    + bytes.fromhex(account[2:])
    + bytes.fromhex(logic_v2[2:])
    + code_hash
    + bytes.fromhex(verifier[2:])
    + verifier_hash
    + int(root).to_bytes(32, "big")
    + (0).to_bytes(8, "big")
    + approval.to_bytes(8, "big")
    + pending_expiry.to_bytes(8, "big")
)
proof = upgrade_proof(account, salts[0], sphs[0], schedule, root)
run([
    "cast", "send", account,
    "scheduleUpgrade(address,address,uint256,uint64,uint256,bytes)",
    logic_v2, verifier, root, str(approval), str(pending_expiry), "0x" + proof,
    "--rpc-url", rpc, "--private-key", key,
])
cited = int(run(["cast", "call", account, "pendingCitedBlock()(uint256)", "--rpc-url", rpc]).split()[0])
run(["cast", "rpc", "anvil_mine", "65", "--rpc-url", rpc])
root = run(["cast", "call", store, "currentRoot()(uint256)", "--rpc-url", rpc]).split()[0]
pending_impl = run(["cast", "call", account, "pendingImplementation()(address)", "--rpc-url", rpc]).split()[0]
pending_hash = bytes.fromhex(run(["cast", "call", account, "pendingCodeHash()(bytes32)", "--rpc-url", rpc])[2:])
pending_verifier = run(["cast", "call", account, "pendingVerifier()(address)", "--rpc-url", rpc]).split()[0]
pending_verifier_hash = bytes.fromhex(run(["cast", "call", account, "pendingVerifierCodeHash()(bytes32)", "--rpc-url", rpc])[2:])
upgrade_nonce = int(run(["cast", "call", account, "upgradeNonce()(uint64)", "--rpc-url", rpc]).split()[0])
execute = k(
    b"PPK_UPGRADE_EXECUTE_V2".ljust(32, b"\x00")
    + chain_id.to_bytes(8, "big")
    + bytes.fromhex(account[2:])
    + bytes.fromhex(pending_impl[2:])
    + pending_hash
    + bytes.fromhex(pending_verifier[2:])
    + pending_verifier_hash
    + cited.to_bytes(8, "big")
    + int(root).to_bytes(32, "big")
    + upgrade_nonce.to_bytes(8, "big")
    + approval.to_bytes(8, "big")
)
proof = upgrade_proof(account, salts[0], sphs[0], execute, root)
run([
    "cast", "send", account,
    "executeUpgrade(uint256,uint64,bytes,bytes)",
    root, str(approval), "0x" + proof, "0x" + proof,
    "--rpc-url", rpc, "--private-key", key,
])
if run(["cast", "call", account, "logicVersion()(uint256)", "--rpc-url", rpc]).split()[0] != "2":
    raise SystemExit("fork upgrade did not install logic v2")

for _ in range(2001):
    run(["cast", "rpc", "evm_mine", "--rpc-url", rpc])

for index, expected in enumerate(created):
    salt = k(secret + index.to_bytes(8, "big"))
    sph = k(salt + policy_key)
    predicted = run(["cast", "call", factory, "predict(bytes32)(address)", "0x" + sph.hex(), "--rpc-url", rpc]).split()[0]
    if predicted.lower() != expected.lower():
        raise SystemExit("recovered address mismatch")
    if run(["cast", "code", predicted, "--rpc-url", rpc]) in ("0x", "0x0"):
        raise SystemExit("recovered account has no code")
    stored = run(["cast", "call", predicted, "senderPolicyHash()(bytes32)", "--rpc-url", rpc]).split()[0]
    if stored.lower() != "0x" + sph.hex():
        raise SystemExit("recovered policy hash mismatch")
    if index == 0 and run(["cast", "call", predicted, "logicVersion()(uint256)", "--rpc-url", rpc]).split()[0] != "2":
        raise SystemExit("recovery missed the upgraded account")

recovered_pending = run(["cast", "call", factory, "predict(bytes32)(address)", "0x" + pending_sph.hex(), "--rpc-url", rpc]).split()[0]
if recovered_pending.lower() != pending.lower():
    raise SystemExit("recovery missed the funded undeployed account")
if run(["cast", "code", recovered_pending, "--rpc-url", rpc]) not in ("0x", "0x0"):
    raise SystemExit("undeployed account unexpectedly has code")
if int(run(["cast", "balance", recovered_pending, "--rpc-url", rpc]).split()[0]) != 10**18:
    raise SystemExit("recovery missed the funded undeployed balance")

foreign = bytes([0x99]) * 32
foreign_key = k(foreign + bytes([0x22]) * 32)
foreign_salt = k(foreign + (0).to_bytes(8, "big"))
foreign_sph = k(foreign_salt + foreign_key)
foreign_addr = run(["cast", "call", factory, "predict(bytes32)(address)", "0x" + foreign_sph.hex(), "--rpc-url", rpc]).split()[0]
if run(["cast", "code", foreign_addr, "--rpc-url", rpc]) not in ("0x", "0x0"):
    raise SystemExit("foreign key recovered an account")
print(json.dumps({
    "fork": fork,
    "forkBlock": int(fork_block),
    "accounts": created,
    "upgraded": created[0],
    "foreign": foreign_addr,
    "blocks": 2001,
}))
PY
