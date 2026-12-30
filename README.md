# zk-pac-sim

![Python](https://img.shields.io/badge/Python-3.12%2B-blue)
![Crypto](https://img.shields.io/badge/Crypto-ECDSA%2FSHA--256%20%7C%20SM2%2FSM3-B5651D)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

`zk-pac-sim` is a local Python and Circom 2 simulator for **Zero-Knowledge Policy-Auditable Consensus (ZK-PAC)**. It integrates Groth16 transaction compliance proofs, pluggable cryptographic suites (`ECDSA/SHA-256` and Chinese `SM2/SM3`), and `(2, 3)` Shamir threshold audit envelopes into an asynchronous PBFT consensus engine.

The prototype tests whether deterministic transaction policies (balance sufficiency, positive transfer amount, and zero interest fee) can be enforced at the consensus layer without exposing transaction metadata on-chain and without giving any single auditor unilateral decryption power.

![ZK-PAC Architecture](docs/architecture.png)

## Components

- **PBFT engine (`node/pbft_node.py`, `node/network.py`, `node/messages.py`)**: Asynchronous `PRE_PREPARE -> PREPARE -> COMMIT` state machine (`n = 3f + 1`, `quorum = 2f + 1`) over a simulated WAN with configurable delay, jitter, and node crash injection. Replicas store conflicting signed `PRE_PREPARE` messages as equivocation evidence.
- **Cryptographic agility (`node/crypto_provider.py`)**: Swappable signing and hashing backend supporting `ECDSA (SECP256R1) / SHA-256` (via `cryptography`) and `SM2 / SM3` (via `snowland-smx`) without modifying consensus logic.
- **ZK policy circuit (`circuits/policy_check.circom`, `node/zk_verifier.py`)**: Circom 2 Groth16 circuit enforcing 64-bit range checks (`Num2Bits(64)`), `balance >= amount`, `amount >= 1`, and `interest_fee === 0`. Outputs a `Poseidon(4)` commitment bound to a public 248-bit `audit_tag`.
- **Threshold audit (`audit/threshold_audit.py`)**: Encrypts private transaction records using AES-256-GCM and splits the ephemeral key across 3 auditors with `(2, 3)` Shamir Secret Sharing over the Mersenne prime $P = 2^{521} - 1$. The public `audit_tag` equals the first 31 bytes of `SHA-256(nonce || ciphertext)`, preventing an attacker from pairing a valid proof with a different encrypted payload.
- **Validation order**: `PBFTNode.on_pre_prepare()` verifies the primary's signature and checks for slot equivocation *before* checking Poseidon commitment replays, `audit_tag` binding, and invoking `snarkjs` verification in a worker thread.

## Repository Layout

```text
zk-pac-sim/
├── audit/
│   └── threshold_audit.py        # (2, 3) Shamir secret sharing + AES-256-GCM envelope
├── benchmarks/
│   ├── run_benchmarks.py         # Scaling (n = 4..16) and primitive microbenchmarks
│   ├── plot_results.py           # Matplotlib figure generator
│   └── results.json              # Raw measurements
├── circuits/
│   ├── policy_check.circom       # Groth16 compliance circuit
│   └── setup_zk.ps1              # Local Powers of Tau and key generation script
├── docs/
│   ├── generate_architecture.py  # Architecture diagram script
│   ├── architecture.png
│   ├── crypto_zk_breakdown.png
│   └── latency_scaling.png
├── node/
│   ├── crypto_provider.py        # ECDSA/SHA-256 and SM2/SM3 backends
│   ├── messages.py               # Block hashing and PBFTMessage serialization
│   ├── network.py                # Async network simulator with WAN delay and faults
│   ├── pbft_node.py              # PBFT consensus and ZK/audit verification hooks
│   ├── tx_builder.py             # Off-chain ZK-PAC transaction builder
│   └── zk_verifier.py            # Python wrapper for snarkjs prove/verify
├── tests/
│   ├── test_pbft.py              # Chained finality, f=1 crash tolerance, 2-fault safety
│   ├── test_crypto.py            # ECDSA/SM2 finality, forgery rejection, fraud proofs
│   ├── test_zk_policy.py         # Circuit constraint boundaries and audit_tag binding
│   ├── test_threshold_audit.py   # Shamir (2, 3) reconstruction, tamper, and ZK linkage
│   └── test_attacks.py           # End-to-end ZK-PAC + 4 adversarial consensus attacks
├── pyproject.toml
├── requirements.txt
├── package.json
└── run_demo.py
```

## Setup and Usage (Windows PowerShell)

Requirements: Python 3.12+, Node.js (LTS), and the `circom` 2.x Windows binary placed at `.venv\Scripts\circom.exe`.

```powershell
git clone https://github.com/MuhammadMoaz295/zk-pac-sim.git
cd zk-pac-sim

python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
npm install

# One-time circuit compilation and local Groth16 key setup
$env:Path = "$PWD\.venv\Scripts;$env:Path"
powershell -ExecutionPolicy Bypass -File circuits/setup_zk.ps1

# Run full test suite (24 tests)
.\.venv\Scripts\python.exe -m pytest -v

# Run 3-scenario demo (ECDSA finality + audit, attack rejections, SM2/SM3 finality)
.\.venv\Scripts\python.exe run_demo.py

# Re-run benchmarks and regenerate figures
.\.venv\Scripts\python.exe -m benchmarks.run_benchmarks
.\.venv\Scripts\python.exe -m benchmarks.plot_results
```

## Evaluation

**Test environment**
- OS / CPU / RAM: Windows 10, `AMD Ryzen 5 PRO 4650U with Radeon Graphics`, `31 GB`
- Runtime: `Python 3.15.3`, `Node.js v26.15.1`
- Network simulation: `base_delay = 20.0 ms`, `jitter = 5.0 ms`
- Microbenchmarks: warmed up prior to timing (`zk_trials = 5`, `crypto_trials = 50`); scaling measurements are single-run per cluster size (`benchmarks/results.json`).

### Primitive Latency

| Operation | Mean ± SD (ms) | Backend |
|---|---:|---|
| Groth16 Prove (`policy_check.circom`) | 864.41 ± 29.73 | `snarkjs` CLI (client-side) |
| Groth16 Verify | 459.88 ± 35.40 | `snarkjs` CLI (per validator) |
| Audit Envelope Seal `(2, 3)` | 0.026 ± 0.001 | AES-256-GCM + pure-Python Shamir |
| Audit Envelope Decrypt (2-of-3) | 0.025 ± 0.001 | Lagrange interpolation + AES-256-GCM |
| ECDSA Sign / Verify (`SECP256R1`) | 0.079 ± 0.002 / 0.186 ± 0.002 | OpenSSL (`cryptography`) |
| SM2 Sign / Verify (`SM2/SM3`) | 4.120 ± 0.708 / 8.585 ± 4.832 | Pure Python (`snowland-smx`) |

![ZK, Audit, and Crypto Microbenchmarks](docs/crypto_zk_breakdown.png)

### Cluster Scaling (`n = 4` to `n = 16`)

| Nodes ($n$) | Faults ($f$) | Msgs/Block ($n + 2n^2$) | Baseline PBFT (ms) | ZK-PAC ECDSA (ms) | ZK-PAC SM2/SM3 (ms) |
|---:|---:|---:|---:|---:|---:|
| 4 | 1 | 36 | 93.60 | 693.45 | 954.57 |
| 7 | 2 | 105 | 109.05 | 937.91 | 1906.83 |
| 10 | 3 | 210 | 133.86 | 1266.80 | 2329.24 |
| 13 | 4 | 351 | 153.22 | 1493.27 | 3186.06 |
| 16 | 5 | 528 | 134.36 | 1445.50 | 4533.50 |

![Finality Latency and Message Scaling](docs/latency_scaling.png)

### Observations

1. **Threshold auditing cost is negligible**: Sealing (`0.026 ms`) and 2-of-3 recovery (`0.025 ms`) add less than 0.01% of the cost of a single Groth16 verification (`459.88 ms`).
2. **Single-process simulator contention**: All $n$ validators run inside one `asyncio` event loop. For `ZK-PAC SM2/SM3` at $n = 16$, serializing 528 pure-Python SM2 verifications (`528 × 8.585 ms ≈ 4,533 ms`) accounts for nearly the entire `4533.50 ms` finality time. In a distributed deployment with native C/Rust SM2 bindings, each node would verify only its own incoming messages (~33 per block at $n = 16$).
3. **Single-run variance**: The minor drop between $n = 13$ and $n = 16$ in `Baseline PBFT` and `ZK-PAC ECDSA` reflects single-run WAN jitter and Windows subprocess scheduling noise across concurrent `snarkjs` verifiers.

## Known Limitations

- **No automated view-change protocol**: Primary rotation (`rotate_view()`) is manual; timeout-triggered PBFT view changes and checkpoint garbage collection are not implemented.
- **Subprocess Groth16 overhead**: Calling `snarkjs` via `subprocess` adds Node.js startup cost to every proof verification. Moving to native Rust/C++ Groth16 batch verification is needed for realistic throughput.
- **Local trusted setup**: `circuits/setup_zk.ps1` generates a local single-party Powers of Tau for development only.
- **Honest-dealer assumption in audit split**: Basic Shamir Secret Sharing assumes the client generates consistent shares; malicious-dealer or malicious-auditor resistance requires Verifiable Secret Sharing (e.g., Feldman VSS).

## License

MIT — see [LICENSE](LICENSE).