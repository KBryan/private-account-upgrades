#!/usr/bin/env bash
# Build the prover and, on a clean checkout, run the local trusted setup.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/usr/local/go/bin:${HOME}/.foundry/bin:${PATH}"
(cd prover && go build -o /tmp/ppk ./cmd/ppk)
if [[ ! -f prover/keys/proving.key || ! -f prover/keys/circuit.ccs ]]; then
  echo "proving key missing; running setup"
  (cd prover && /tmp/ppk setup keys)
fi
cp prover/keys/Groth16Verifier.sol contracts/verifier/Groth16Verifier.sol
python3 - << 'PY'
from pathlib import Path
src = Path("contracts/verifier/Groth16Verifier.sol")
text = src.read_text()
if "contract Verifier {" not in text:
    raise SystemExit("unexpected verifier source")
text = text.replace(
    "contract Verifier {",
    "contract VerifierV2 {\n    /// Distinct runtime code for the second verifier deployment.\n    uint256 public constant VERIFIER_GENERATION = 2;\n",
    1,
)
Path("contracts/verifier/Groth16VerifierV2.sol").write_text(text)
PY
