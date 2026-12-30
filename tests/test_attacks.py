import asyncio
import copy
import json
import time
import pytest

from audit.threshold_audit import ThresholdAuditManager
from node.crypto_provider import CryptoProvider
from node.messages import Block, MessageType, PBFTMessage
from node.network import AsyncNetwork
from node.pbft_node import PBFTNode
from node.tx_builder import build_zk_pac_tx, envelope_from_tx
from node.zk_verifier import ZKPolicyVerifier


@pytest.fixture(scope="module")
def zk() -> ZKPolicyVerifier:
    return ZKPolicyVerifier()


@pytest.fixture(scope="module")
def audit_mgr() -> ThresholdAuditManager:
    return ThresholdAuditManager(threshold=2, total_auditors=3)


async def _start_zk_pac_cluster(
    zk: ZKPolicyVerifier,
    audit_mgr: ThresholdAuditManager,
    suite: str = "ecdsa_sha256",
    total_nodes: int = 4,
) -> tuple[AsyncNetwork, CryptoProvider, list[PBFTNode], list[asyncio.Task]]:
    network = AsyncNetwork(base_delay_ms=10.0, jitter_ms=2.0)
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
    return network, crypto, nodes, tasks


async def _stop_cluster(tasks: list[asyncio.Task]) -> None:
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


async def _wait_until(predicate, timeout_s: float = 10.0) -> bool:
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.02)
    return False


def test_zk_pac_end_to_end_finality_and_threshold_audit(
    zk: ZKPolicyVerifier, audit_mgr: ThresholdAuditManager
) -> None:
    async def scenario() -> None:
        _, _, nodes, tasks = await _start_zk_pac_cluster(zk, audit_mgr)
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
            assert prove_ms > 0.0

            proposed = await nodes[0].propose([tx])
            assert proposed is not None

            committed = await asyncio.gather(
                *(node.wait_for_commit(proposed.height, timeout_s=10.0) for node in nodes)
            )
            assert all(committed)

            # All 4 replicas finalized the exact same block with zero plaintext leakage
            expected_digest = proposed.digest()
            for node in nodes:
                assert len(node.ledger) == 1
                assert node.ledger[0].digest() == expected_digest
                assert node.rejected_policy_blocks == 0
                assert len(node.zk_verify_times_ms) == 1

            raw_ledger_json = json.dumps(nodes[0].ledger[0].transactions)
            assert "Moaz" not in raw_ledger_json
            assert "Ahsan" not in raw_ledger_json
            assert '"balance"' not in raw_ledger_json

            # Threshold selective disclosure directly from the committed ledger
            committed_env = envelope_from_tx(nodes[0].ledger[0].transactions[0])
            with pytest.raises(ValueError, match="Insufficient shares"):
                audit_mgr.decrypt_envelope(committed_env, [shares[1]])

            recovered = audit_mgr.decrypt_envelope(
                committed_env, [shares[1], shares[2]]
            )
            assert recovered == {
                "sender": "Moaz",
                "receiver": "Ahsan",
                "balance": 1000,
                "amount": 250,
                "interest_fee": 0,
            }
        finally:
            await _stop_cluster(tasks)

    asyncio.run(scenario())


def test_attack_1_forged_zk_proof_rejected(
    zk: ZKPolicyVerifier, audit_mgr: ThresholdAuditManager
) -> None:
    async def scenario() -> None:
        _, _, nodes, tasks = await _start_zk_pac_cluster(zk, audit_mgr)
        try:
            valid_tx, _, _ = build_zk_pac_tx(
                sender="Moaz",
                receiver="Ahsan",
                balance=1000,
                amount=250,
                interest_fee=0,
                zk_verifier=zk,
                audit_manager=audit_mgr,
            )

            # Mutate the Groth16 proof curve point pi_a[0]
            forged_tx = copy.deepcopy(valid_tx)
            forged_tx["zk_proof"]["pi_a"][0] = str(
                int(forged_tx["zk_proof"]["pi_a"][0]) + 1
            )

            await nodes[0].propose([forged_tx])

            all_rejected = await _wait_until(
                lambda: all(n.rejected_policy_blocks == 1 for n in nodes),
                timeout_s=10.0,
            )
            assert all_rejected is True
            for node in nodes:
                assert len(node.ledger) == 0
                assert len(node.prepared_slots) == 0
                assert len(node.committed_slots) == 0
        finally:
            await _stop_cluster(tasks)

    asyncio.run(scenario())


def test_attack_2_swapped_audit_envelope_rejected(
    zk: ZKPolicyVerifier, audit_mgr: ThresholdAuditManager
) -> None:
    async def scenario() -> None:
        _, _, nodes, tasks = await _start_zk_pac_cluster(zk, audit_mgr)
        try:
            tx_a, _, _ = build_zk_pac_tx(
                sender="Moaz",
                receiver="Ahsan",
                balance=1000,
                amount=250,
                interest_fee=0,
                zk_verifier=zk,
                audit_manager=audit_mgr,
            )
            tx_b, _, _ = build_zk_pac_tx(
                sender="Mallory",
                receiver="Mallory",
                balance=500,
                amount=10,
                interest_fee=0,
                zk_verifier=zk,
                audit_manager=audit_mgr,
            )

            swapped_tx = copy.deepcopy(tx_a)
            swapped_tx["audit_envelope"] = copy.deepcopy(tx_b["audit_envelope"])

            await nodes[0].propose([swapped_tx])

            all_rejected = await _wait_until(
                lambda: all(n.rejected_policy_blocks == 1 for n in nodes),
                timeout_s=10.0,
            )
            assert all_rejected is True
            for node in nodes:
                assert len(node.ledger) == 0
                assert len(node.prepared_slots) == 0
        finally:
            await _stop_cluster(tasks)

    asyncio.run(scenario())


def test_attack_3_plaintext_bypass_and_replay_rejected(
    zk: ZKPolicyVerifier, audit_mgr: ThresholdAuditManager
) -> None:
    async def scenario() -> None:
        _, _, nodes, tasks = await _start_zk_pac_cluster(zk, audit_mgr)
        try:
            plaintext_tx = {
                "from": "Mallory",
                "to": "Mallory",
                "amount": 999999,
                "interest_fee": 25,
            }
            await nodes[0].propose([plaintext_tx])

            rejected_plaintext = await _wait_until(
                lambda: all(n.rejected_policy_blocks == 1 for n in nodes),
                timeout_s=5.0,
            )
            assert rejected_plaintext is True
            assert all(len(n.ledger) == 0 for n in nodes)

            valid_tx, _, _ = build_zk_pac_tx(
                sender="Moaz",
                receiver="Ahsan",
                balance=1000,
                amount=250,
                interest_fee=0,
                zk_verifier=zk,
                audit_manager=audit_mgr,
            )
            good_block = await nodes[0].propose([valid_tx])
            assert good_block is not None

            committed = await asyncio.gather(
                *(
                    node.wait_for_commit(good_block.height, timeout_s=10.0)
                    for node in nodes
                )
            )
            assert all(committed)
            assert all(len(n.ledger) == 1 for n in nodes)

            await nodes[0].propose([copy.deepcopy(valid_tx)])

            rejected_replay = await _wait_until(
                lambda: all(n.rejected_policy_blocks == 2 for n in nodes),
                timeout_s=5.0,
            )
            assert rejected_replay is True
            assert all(len(n.ledger) == 1 for n in nodes)
        finally:
            await _stop_cluster(tasks)

    asyncio.run(scenario())


def test_attack_4_forged_signature_blocked_before_zk_verify(
    zk: ZKPolicyVerifier, audit_mgr: ThresholdAuditManager
) -> None:
    async def scenario() -> None:
        network, _, nodes, tasks = await _start_zk_pac_cluster(zk, audit_mgr)
        try:
            valid_tx, _, _ = build_zk_pac_tx(
                sender="Moaz",
                receiver="Ahsan",
                balance=1000,
                amount=250,
                interest_fee=0,
                zk_verifier=zk,
                audit_manager=audit_mgr,
            )
            spoofed_block = Block(
                height=1, previous_hash="0" * 64, transactions=[valid_tx]
            )
            forged_msg = PBFTMessage(
                msg_type=MessageType.PRE_PREPARE,
                view=0,
                seq=1,
                digest=spoofed_block.digest(),
                sender_id=0,
                payload=spoofed_block,
                signature="deadbeef",
            )

            await network.send(1, forged_msg)

            caught = await _wait_until(
                lambda: nodes[1].rejected_forgeries == 1, timeout_s=3.0
            )
            assert caught is True
            assert nodes[1].rejected_policy_blocks == 0
            assert len(nodes[1].zk_verify_times_ms) == 0
            assert len(nodes[1].ledger) == 0
        finally:
            await _stop_cluster(tasks)

    asyncio.run(scenario())