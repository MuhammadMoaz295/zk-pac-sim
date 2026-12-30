import asyncio
import copy
import json
import time

from audit.threshold_audit import ThresholdAuditManager
from node.crypto_provider import CryptoProvider
from node.network import AsyncNetwork
from node.pbft_node import PBFTNode
from node.tx_builder import build_zk_pac_tx, envelope_from_tx
from node.zk_verifier import ZKPolicyVerifier


def _banner(title: str) -> None:
    line = "=" * 68
    print(f"\n{line}\n  {title}\n{line}")


async def _wait_until(predicate, timeout_s: float = 10.0) -> bool:
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.02)
    return False


async def _run_cluster(
    zk: ZKPolicyVerifier,
    audit_mgr: ThresholdAuditManager,
    suite: str,
    total_nodes: int = 4,
) -> tuple[AsyncNetwork, list[PBFTNode], list[asyncio.Task]]:
    network = AsyncNetwork(base_delay_ms=15.0, jitter_ms=3.0)
    crypto = CryptoProvider(suite=suite)
    nodes = [
        PBFTNode(
            node_id=i,
            total_nodes=total_nodes,
            network=network,
            crypto=crypto,
            zk_verifier=zk,
            audit_manager=audit_mgr,
        )
        for i in range(total_nodes)
    ]
    tasks = [asyncio.create_task(node.run()) for node in nodes]
    return network, nodes, tasks


async def _stop_cluster(tasks: list[asyncio.Task]) -> None:
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


async def main() -> None:
    zk = ZKPolicyVerifier()
    audit_mgr = ThresholdAuditManager(threshold=2, total_auditors=3)

    # ------------------------------------------------------------------
    # DEMO 1: Honest ZK-PAC Finality + Zero Leakage + (2, 3) Audit
    # ------------------------------------------------------------------
    _banner("DEMO 1: ZK-PAC End-to-End Consensus (ECDSA/SHA-256 + Groth16)")
    net, nodes, tasks = await _run_cluster(zk, audit_mgr, suite="ecdsa_sha256")
    try:
        tx, shares, prove_ms = build_zk_pac_tx(
            sender="Moaz",
            receiver="Ahsan",
            balance=1000,
            amount=250,
            interest_fee=0,
            zk_verifier=zk,
            audit_manager=audit_mgr,
        )
        print(f"[Client] Sealed (2,3) audit envelope + Groth16 proof in {prove_ms:.1f} ms")
        print(f"[Client] Public signals only: commitment={tx['public_signals'][0][:18]}...")

        t0 = time.perf_counter()
        block = await nodes[0].propose([tx])
        assert block is not None
        ok_all = await asyncio.gather(
            *(n.wait_for_commit(block.height, timeout_s=15.0) for n in nodes)
        )
        finality_ms = (
            max(n.committed_at[block.height] for n in nodes) - t0
        ) * 1000.0
        assert all(ok_all)

        on_chain_blob = json.dumps(nodes[0].ledger[0].transactions)
        leaked = any(
            secret in on_chain_blob for secret in ("Moaz", "Ahsan", '"balance"')
        )
        print(f"[PBFT]   4/4 replicas finalized block #{block.height} in {finality_ms:.1f} ms")
        print(f"[PBFT]   Plaintext leaked on ledger?: {leaked} (Messages sent: {net.messages_sent})")

        # Selective disclosure directly from the finalized ledger
        committed_env = envelope_from_tx(nodes[0].ledger[0].transactions[0])
        try:
            audit_mgr.decrypt_envelope(committed_env, [shares[1]])
        except ValueError as err:
            print(f"[Audit]  1-of-3 Auditor blocked -> {err}")

        recovered = audit_mgr.decrypt_envelope(
            committed_env, [shares[1], shares[3]]
        )
        print(f"[Audit]  2-of-3 Quorum (Auditors 1 & 3) decrypted -> {recovered}")

        # ------------------------------------------------------------------
        # DEMO 2: Adversarial Policy & Envelope-Swap Rejection
        # ------------------------------------------------------------------
        _banner("DEMO 2: Adversarial Defense (Interest Violation + Envelope Swap)")

        # 2A: Non-zero interest fee fails inside Circom R1CS constraints
        try:
            build_zk_pac_tx(
                sender="Mallory",
                receiver="Mallory",
                balance=1000,
                amount=250,
                interest_fee=15,
                zk_verifier=zk,
                audit_manager=audit_mgr,
            )
        except ValueError as err:
            print(f"[Policy] Non-zero interest_fee=15 blocked -> {err}")

        # 2B: Swapping a different encrypted envelope onto a genuine ZK proof
        other_env, _ = audit_mgr.create_envelope(
            {"sender": "Mallory", "receiver": "Fake", "balance": 10, "amount": 10}
        )
        swapped_tx = copy.deepcopy(tx)
        swapped_tx["audit_envelope"]["nonce_hex"] = other_env.nonce_hex
        swapped_tx["audit_envelope"]["ciphertext_hex"] = other_env.ciphertext_hex
        swapped_tx["audit_envelope"]["audit_tag"] = other_env.audit_tag

        await nodes[0].propose([swapped_tx])
        rejected = await _wait_until(
            lambda: all(n.rejected_policy_blocks == 1 for n in nodes),
            timeout_s=10.0,
        )
        assert rejected is True
        print(
            f"[PBFT]   Swapped audit envelope rejected by 4/4 validators "
            f"(ledger height still {len(nodes[0].ledger)})"
        )
    finally:
        await _stop_cluster(tasks)

    # ------------------------------------------------------------------
    # DEMO 3: Crypto Agility — Chinese National Standards (SM2 / SM3)
    # ------------------------------------------------------------------
    _banner("DEMO 3: Crypto Agility — Swapping to Chinese SM2/SM3 Standards")
    sm2_net, sm2_nodes, sm2_tasks = await _run_cluster(
        zk, audit_mgr, suite="sm2_sm3"
    )
    try:
        sm2_tx, _, sm2_prove_ms = build_zk_pac_tx(
            sender="Alice",
            receiver="Bob",
            balance=2000,
            amount=600,
            interest_fee=0,
            zk_verifier=zk,
            audit_manager=audit_mgr,
        )
        t0 = time.perf_counter()
        sm2_block = await sm2_nodes[0].propose([sm2_tx])
        assert sm2_block is not None
        sm2_ok = await asyncio.gather(
            *(
                n.wait_for_commit(sm2_block.height, timeout_s=20.0)
                for n in sm2_nodes
            )
        )
        sm2_finality_ms = (
            max(n.committed_at[sm2_block.height] for n in sm2_nodes) - t0
        ) * 1000.0
        assert all(sm2_ok)
        print(
            f"[SM2/3]  4/4 replicas finalized ZK-PAC block in {sm2_finality_ms:.1f} ms "
            f"(prove={sm2_prove_ms:.1f} ms, msgs={sm2_net.messages_sent})"
        )
    finally:
        await _stop_cluster(sm2_tasks)

    _banner("ZK-PAC PROTOTYPE DEMO COMPLETE")


if __name__ == "__main__":
    asyncio.run(main())