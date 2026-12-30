# ZK-PAC: Zero-Knowledge Policy-Auditable Consensus (`zk-pac-sim`)

![Python](https://img.shields.io/badge/Python-3.12%2B-blue)
![Circom](https://img.shields.io/badge/ZK-Circom%202%20%7C%20Groth16-2D6A4F)
![Crypto](https://img.shields.io/badge/Crypto-ECDSA%2FSHA--256%20%7C%20SM2%2FSM3-B5651D)
![Tests](https://img.shields.io/badge/pytest-24%20passing-brightgreen)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

**ZK-PAC** embeds pluggable **Groth16 zero-knowledge compliance circuits**, **cryptographic agility** (`ECDSA/SHA-256` and Chinese national standards `SM2/SM3`), and **$(t, k)$ threshold selective disclosure** directly into an asynchronous **PBFT** consensus engine.

This research prototype demonstrates how open and hybrid permissioned blockchains can enforce deterministic compliance rules (balance sufficiency, positive transfer amounts, and zero-interest constraints) at the consensus layer **without leaking private commercial data on-chain** and **without granting any single authority unilateral surveillance power**.

![ZK-PAC System Architecture](docs/architecture.png)

---

## Core Architecture & Features

- **Asynchronous PBFT Engine (`n = 3f + 1`, `quorum = 2f + 1`):** Implements full `PRE_PREPARE -> PREPARE -> COMMIT` consensus with simulated WAN latency/jitter, crash-fault injection (`offline_nodes`), and non-repudiable **equivocation fraud proofs** stored whenever a Byzantine primary signs conflicting proposals for the same `(view, seq)`.
- **Cryptographic Agility (`node/crypto_provider.py`):** Runtime-swappable signature and hashing backend supporting both international **ECDSA (SECP256R1) / SHA-256** and China's **SM2 / SM3** ShangMi national standards with zero consensus-layer code changes.
- **Groth16 Zero-Knowledge Policy Circuit (`circuits/policy_check.circom`):** Circom 2 arithmetic circuit enforcing 64-bit finite-field range checks (`Num2Bits(64)`), `balance >= amount`, `amount >= 1`, `interest_fee === 0`, and a `Poseidon(4)` commitment cryptographically bound to a 248-bit public `audit_tag`.
- **Threshold `(2, 3)` Audit Envelope (`audit/threshold_audit.py`):** Pure-Python Shamir Secret Sharing over Mersenne prime $P = 2^{521} - 1$ paired with **AES-256-GCM** authenticated encryption (`audit_tag = SHA-256(nonce || ciphertext)[:31]`). Any single auditor is information-theoretically blocked; any 2 of 3 auditors recover the exact transaction metadata during disputes.
- **Defense-in-Depth Validation Ordering (`node/pbft_node.py`):** Signature verification and equivocation detection execute *before* spawning `snarkjs` Groth16 verification, protecting validators against signature-forgery CPU DoS, proof tampering, audit-envelope swapping, plaintext bypass, and Poseidon commitment replay.

---

## Security Properties & Automated Test Suite (24 Tests)

| Test Module | Tests | Verified Properties |
|---|---:|---|
| `tests/test_pbft_day1.py` | 3 | Normal 4-node finality across chained blocks, `f = 1` crash tolerance, and 2-fault safety without forking |
| `tests/test_crypto_day2.py` | 5 | Authenticated PBFT under both `ECDSA/SHA-256` and `SM2/SM3`, forgery rejection, split-vote safety, and verifiable equivocation fraud proofs |
| `tests/test_zk_day3.py` | 5 | Compliant Groth16 proofs (including `balance == amount` boundary), insufficient balance, zero amount, non-zero interest fee, and tampered `audit_tag` rejection |
| `tests/test_audit_day4.py` | 6 | All 2-of-3 and 3-of-3 Shamir reconstructions, single-auditor failure, duplicate/corrupted share rejection, AES-GCM ciphertext tampering, and end-to-end binding with `ZKPolicyVerifier` |
| `tests/test_attacks.py` | 5 | End-to-end ZK-PAC finality + selective disclosure, plus 4 adversarial consensus attacks: forged Groth16 proof, swapped audit envelope, plaintext bypass + commitment replay, and forged-signature DoS guard |

---

## Repository Structure

```text
zk-pac-sim/
├── audit/
│   ├── __init__.py
│   └── threshold_audit.py       # Pure-Python (2, 3) Shamir + AES-256-GCM audit envelope
├── benchmarks/
│   ├── __init__.py
│   ├── run_benchmarks.py        # Cluster scaling (n = 4..16) & component microbenchmarks
│   ├── plot_results.py          # 300-DPI Matplotlib chart exporter
│   └── results.json             # Raw warmed-up benchmark measurements
├── circuits/
│   ├── policy_check.circom      # Circom 2 Groth16 compliance circuit
│   └── setup_zk.ps1             # Local Powers of Tau & proving/verification key setup
├── docs/
│   ├── generate_architecture.py # Reproducible architecture diagram generator
│   ├── architecture.png         # System architecture diagram
│   ├── latency_scaling.png      # Finality latency & O(n^2) message scaling
│   └── crypto_zk_breakdown.png  # Per-tx ZK/audit & ECDSA vs. SM2 breakdown
├── node/
│   ├── crypto_provider.py       # Pluggable ECDSA/SHA-256 and SM2/SM3 provider
│   ├── messages.py              # Deterministic Block digest & PBFTMessage signing bytes
│   ├── network.py               # AsyncNetwork with WAN delay, jitter & crash injection
│   ├── pbft_node.py             # Authenticated PBFT + ZK/Audit enforcement engine
│   ├── tx_builder.py            # Off-chain ZK-PAC transaction & envelope builder
│   └── zk_verifier.py           # Python-to-snarkjs Groth16 prover/verifier bridge
├── tests/                       # 24 automated pytest checks across all 5 layers
├── run_demo.py                  # Interactive 3-part end-to-end terminal demonstration
├── package.json                 # Local Node.js dependencies (snarkjs, circomlib)
├── requirements.txt             # Python dependencies
└── LICENSE                      # MIT License
```

---

## Quick Start (Windows PowerShell)

**Prerequisites:** Python 3.12+, Node.js (LTS), and the `circom` 2.x Windows binary placed at `.venv\Scripts\circom.exe`.

```powershell
# 1. Clone and enter the repository
git clone [https://github.com/](https://github.com/)MuhammadMoaz295/zk-pac-sim.git
cd zk-pac-sim

# 2. Create virtual environment and install dependencies
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
npm install

# 3. Compile policy_check.circom & generate local Groth16 keys (one-time)
$env:Path = "$PWD\.venv\Scripts;$env:Path"
powershell -ExecutionPolicy Bypass -File circuits/setup_zk.ps1

# 4. Run the full 24-test security and consensus suite
.\.venv\Scripts\python.exe -m pytest -v

# 5. Run the interactive 3-part end-to-end demo
.\.venv\Scripts\python.exe run_demo.py

# 6. Reproduce benchmarks and 300-DPI charts
.\.venv\Scripts\python.exe -m benchmarks.run_benchmarks
.\.venv\Scripts\python.exe -m benchmarks.plot_results
```

---

## Sample End-to-End Demo Output (`run_demo.py`)

```text
====================================================================
  DEMO 1: ZK-PAC End-to-End Consensus (ECDSA/SHA-256 + Groth16)
====================================================================
[Client] Sealed (2,3) audit envelope + Groth16 proof in 887.4 ms
[Client] Public signals only: commitment=203789451604464345...
[PBFT]   4/4 replicas finalized block #1 in 666.5 ms
[PBFT]   Plaintext leaked on ledger?: False (Messages sent: 36)
[Audit]  1-of-3 Auditor blocked -> Insufficient shares: need at least 2, got 1.
[Audit]  2-of-3 Quorum (Auditors 1 & 3) decrypted -> {'amount': 250, 'balance': 1000, 'interest_fee': 0, 'receiver': 'Ahsan', 'sender': 'Moaz'}

====================================================================
  DEMO 2: Adversarial Defense (Interest Violation + Envelope Swap)
====================================================================
[Policy] Non-zero interest_fee=15 blocked -> Policy circuit rejected witness: ERROR:  4 Error in template PolicyCheck_78 line: 40
[PBFT]   Swapped audit envelope rejected by 4/4 validators (ledger height still 1)

====================================================================
  DEMO 3: Crypto Agility — Swapping to Chinese SM2/SM3 Standards
====================================================================
[SM2/3]  4/4 replicas finalized ZK-PAC block in 988.2 ms (prove=909.4 ms, msgs=36)
```

---

## Experimental Evaluation

All experiments were executed locally under simulated WAN network latency (`base_delay = 20 ms`, `jitter = 5 ms`) with warmed-up microbenchmarks (`zk_trials = 5`, `crypto_trials = 50`). Raw measurements are stored in `benchmarks/results.json`.

### 1. Component Microbenchmarks

| Component | Mean Latency (ms) | Implementation Notes |
|---|---:|---|
| Groth16 Prove (`policy_check.circom`) | **864.4** | Client-side off-chain proof generation via `snarkjs` |
| Groth16 Verify (`snarkjs`) | **459.9** | Validator-side BN254 pairing check |
| Threshold Audit Seal `(2, 3)` | **0.026** | AES-256-GCM + Shamir split over $\mathbb{F}_{2^{521}-1}$ |
| Threshold Audit Decrypt (2-of-3) | **0.025** | Lagrange interpolation at $x = 0$ + AEAD decrypt |
| ECDSA Sign / Verify (`SECP256R1`) | **0.079 / 0.186** | Native C/OpenSSL via `cryptography` |
| SM2 Sign / Verify (`SM2/SM3`) | **4.12 / 8.59** | Pure Python via `snowland-smx` |

![Per-Transaction ZK, Audit, and Crypto Breakdown](docs/crypto_zk_breakdown.png)

### 2. Cluster Scaling (`n = 4` to `n = 16`)

| Nodes ($n$) | Faults ($f$) | Msgs/Block ($n + 2n^2$) | Baseline PBFT (ms) | ZK-PAC ECDSA (ms) | ZK-PAC SM2/SM3 (ms) |
|---:|---:|---:|---:|---:|---:|
| 4 | 1 | 36 | 93.6 | 693.5 | 954.6 |
| 7 | 2 | 105 | 109.0 | 937.9 | 1906.8 |
| 10 | 3 | 210 | 133.9 | 1266.8 | 2329.2 |
| 13 | 4 | 351 | 153.2 | 1493.3 | 3186.1 |
| 16 | 5 | 528 | 134.4 | 1445.5 | 4533.5 |

![Block Finality Latency and Communication Scaling](docs/latency_scaling.png)

### 3. Key Systems Findings & Planned Master's Thesis Extensions

1. **Threshold Auditing Adds Negligible Overhead:** `(2, 3)` Shamir key splitting (`0.026 ms`) and 2-of-3 Lagrange reconstruction (`0.025 ms`) account for less than **0.01%** of Groth16 verification latency (`459.9 ms`).
2. **Isolating Subprocess & Pure-Python Bottlenecks:** Because all $n$ simulated validators share a single Python event loop, total verified messages scale quadratically as $n + 2n^2$ (`36` at $n = 4$ up to `528` at $n = 16$). At $n = 16$, serial pure-Python SM2 verification (`528 × 8.59 ms ≈ 4.54 s`) dominates finality latency, whereas per-replica verification in a distributed C/Rust deployment drops to single-digit milliseconds.
3. **Planned Research Extensions:**
   - Replace CLI `snarkjs` spawning with native Rust/C++ Groth16 **batch verification** to amortize validator pairing costs.
   - Integrate native C/Rust **SM2/SM3** bindings (e.g., GmSSL / Tongsuo) to eliminate the pure-Python signing overhead.
   - Upgrade PBFT's $O(n^2)$ view agreement to linear-communication **HotStuff / pipelined BFT** and harden threshold auditing with **Feldman Verifiable Secret Sharing (VSS)** against malicious auditors.

---

## License

This project is released under the [MIT License](LICENSE).