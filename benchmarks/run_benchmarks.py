import asyncio
import json
from pathlib import Path
import statistics
import time

from audit.threshold_audit import ThresholdAuditManager
from node.crypto_provider import CryptoProvider
from node.network import AsyncNetwork
from node.pbft_node import PBFTNode
from node.tx_builder import build_zk_pac_tx
from node.zk_verifier import ZKPolicyVerifier

CLUSTER_SIZES = [4, 7, 10, 13, 16]


async def benchmark_consensus_once(
    total_nodes: int,
    suite: str,
    enable_zk: bool,
    zk: ZKPolicyVerifier,
    audit_mgr: ThresholdAuditManager,
    base_delay_ms: float = 20.0,
    jitter_ms: float = 5.0,
) -> dict:
    # Client generates proof + audit envelope off-chain before proposing
    if enable_zk:
        tx, _, prove_ms = build_zk_pac_tx(
            sender="Moaz",
            receiver="Ahsan",
            balance=1000,
            amount=250,
            interest_fee=0,
            zk_verifier=zk,
            audit_manager=audit_mgr,
        )
    else:
        tx = {"from": "Moaz", "to": "Ahsan", "amount": 250}
        prove_ms = 0.0

    network = AsyncNetwork(base_delay_ms=base_delay_ms, jitter_ms=jitter_ms)
    crypto = CryptoProvider(suite=suite)
    nodes = [
        PBFTNode(
            node_id=i,
            total_nodes=total_nodes,
            network=network,
            crypto=crypto,
            zk_verifier=zk if enable_zk else None,
            audit_manager=audit_mgr if enable_zk else None,
        )
        for i in range(total_nodes)
    ]
    tasks = [asyncio.create_task(node.run()) for node in nodes]

    try:
        t0 = time.perf_counter()
        block = await nodes[0].propose([tx])
        assert block is not None

        committed = await asyncio.gather(
            *(
                node.wait_for_commit(block.height, timeout_s=60.0)
                for node in nodes
            )
        )
        assert all(committed), f"Timeout at n={total_nodes} ({suite})"

        # Use exact commit timestamps to avoid wait_for_commit polling jitter
        finality_ms = (
            max(node.committed_at[block.height] for node in nodes) - t0
        ) * 1000.0

        # Let any trailing COMMIT broadcasts finish for an exact message count
        await asyncio.sleep(0.05)

        zk_times = [t for node in nodes for t in node.zk_verify_times_ms]
        avg_verify_ms = statistics.mean(zk_times) if zk_times else 0.0

        return {
            "finality_ms": round(finality_ms, 2),
            "prove_ms": round(prove_ms, 2),
            "avg_verify_ms": round(avg_verify_ms, 2),
            "messages_sent": network.messages_sent,
        }
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


def benchmark_components(
    zk: ZKPolicyVerifier,
    audit_mgr: ThresholdAuditManager,
    zk_trials: int = 5,
    crypto_trials: int = 50,
) -> dict:
    record = {
        "sender": "Moaz",
        "receiver": "Ahsan",
        "balance": 1000,
        "amount": 250,
        "interest_fee": 0,
    }

    # 1. Warm up Node/snarkjs, then benchmark Groth16 prove & verify
    w_proof, w_pub, _ = zk.prove(1000, 250, 0, 12345, 54321)
    assert zk.verify(w_proof, w_pub, expected_audit_tag=54321)[0] is True

    prove_times: list[float] = []
    verify_times: list[float] = []
    for i in range(zk_trials):
        proof, pub_signals, p_ms = zk.prove(
            balance=1000,
            amount=250,
            interest_fee=0,
            blinding_factor=100000 + i,
            audit_tag=900000 + i,
        )
        ok, v_ms = zk.verify(proof, pub_signals, expected_audit_tag=900000 + i)
        assert ok is True
        prove_times.append(p_ms)
        verify_times.append(v_ms)

    # 2. Warm up AES-GCM / OS RNG, then benchmark (2, 3) Shamir audit envelope
    for _ in range(5):
        w_env, w_shares = audit_mgr.create_envelope(record)
        assert audit_mgr.decrypt_envelope(w_env, [w_shares[1], w_shares[2]]) == record

    seal_times: list[float] = []
    decrypt_times: list[float] = []
    for _ in range(crypto_trials):
        t0 = time.perf_counter()
        env, shares = audit_mgr.create_envelope(record)
        seal_times.append((time.perf_counter() - t0) * 1000.0)

        t1 = time.perf_counter()
        recovered = audit_mgr.decrypt_envelope(env, [shares[1], shares[2]])
        decrypt_times.append((time.perf_counter() - t1) * 1000.0)
        assert recovered == record

    # 3. Warm up OpenSSL / SM2, then benchmark sign & verify
    sample = b"zk-pac-sim:benchmark:view=0:seq=1:digest=" + b"a" * 64
    suite_stats: dict[str, dict[str, float]] = {}
    for suite in ("ecdsa_sha256", "sm2_sm3"):
        cp = CryptoProvider(suite=suite)
        cp.register_node(0)

        for _ in range(5):
            w_sig = cp.sign(0, sample)
            assert cp.verify(0, sample, w_sig) is True

        sign_times: list[float] = []
        ver_times: list[float] = []
        for _ in range(crypto_trials):
            t0 = time.perf_counter()
            sig = cp.sign(0, sample)
            sign_times.append((time.perf_counter() - t0) * 1000.0)

            t1 = time.perf_counter()
            assert cp.verify(0, sample, sig) is True
            ver_times.append((time.perf_counter() - t1) * 1000.0)

        suite_stats[suite] = {
            "sign_mean_ms": round(statistics.mean(sign_times), 3),
            "sign_std_ms": round(statistics.stdev(sign_times), 3),
            "verify_mean_ms": round(statistics.mean(ver_times), 3),
            "verify_std_ms": round(statistics.stdev(ver_times), 3),
        }

    return {
        "zk_prove_mean_ms": round(statistics.mean(prove_times), 2),
        "zk_prove_std_ms": round(statistics.stdev(prove_times), 2),
        "zk_verify_mean_ms": round(statistics.mean(verify_times), 2),
        "zk_verify_std_ms": round(statistics.stdev(verify_times), 2),
        "audit_seal_mean_ms": round(statistics.mean(seal_times), 3),
        "audit_seal_std_ms": round(statistics.stdev(seal_times), 3),
        "audit_decrypt_mean_ms": round(statistics.mean(decrypt_times), 3),
        "audit_decrypt_std_ms": round(statistics.stdev(decrypt_times), 3),
        "crypto_suites": suite_stats,
    }


async def run_all_benchmarks() -> dict:
    zk = ZKPolicyVerifier()
    audit_mgr = ThresholdAuditManager(threshold=2, total_auditors=3)

    print("[1/2] Benchmarking ZK, Threshold Audit, and ECDSA vs. SM2 primitives...")
    components = benchmark_components(zk, audit_mgr)

    print("[2/2] Benchmarking PBFT vs. ZK-PAC scaling (n = 4, 7, 10, 13, 16)...")
    modes = [
        ("baseline_ecdsa", "ecdsa_sha256", False),
        ("zkpac_ecdsa", "ecdsa_sha256", True),
        ("zkpac_sm2", "sm2_sm3", True),
    ]
    scaling: dict[str, list[dict]] = {name: [] for name, _, _ in modes}

    for n in CLUSTER_SIZES:
        for mode_name, suite, enable_zk in modes:
            res = await benchmark_consensus_once(
                total_nodes=n,
                suite=suite,
                enable_zk=enable_zk,
                zk=zk,
                audit_mgr=audit_mgr,
            )
            res["n"] = n
            res["f"] = (n - 1) // 3
            scaling[mode_name].append(res)
            print(
                f"  n={n:2d} | {mode_name:14s} | "
                f"finality={res['finality_ms']:8.1f} ms | "
                f"msgs={res['messages_sent']}"
            )

    return {
        "network_config": {"base_delay_ms": 20.0, "jitter_ms": 5.0},
        "cluster_sizes": CLUSTER_SIZES,
        "components": components,
        "scaling": scaling,
    }


def print_markdown_summary(data: dict) -> None:
    print("\n--- Copy-ready README Scaling Table ---")
    print(
        "| Nodes ($n$) | Faults ($f$) | Msgs/Block | "
        "Baseline PBFT (ms) | ZK-PAC ECDSA (ms) | ZK-PAC SM2/SM3 (ms) |"
    )
    print("|---:|---:|---:|---:|---:|---:|")
    for idx, n in enumerate(data["cluster_sizes"]):
        b = data["scaling"]["baseline_ecdsa"][idx]
        ze = data["scaling"]["zkpac_ecdsa"][idx]
        zs = data["scaling"]["zkpac_sm2"][idx]
        print(
            f"| {n} | {b['f']} | {b['messages_sent']} | "
            f"{b['finality_ms']:.1f} | {ze['finality_ms']:.1f} | "
            f"{zs['finality_ms']:.1f} |"
        )


if __name__ == "__main__":
    results = asyncio.run(run_all_benchmarks())
    out_path = Path(__file__).resolve().parent / "results.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\nSaved raw benchmark data to {out_path}")
    print_markdown_summary(results)