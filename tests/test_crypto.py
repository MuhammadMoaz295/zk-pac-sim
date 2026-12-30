import asyncio
import pytest

from node.crypto_provider import CryptoProvider
from node.messages import Block, MessageType, PBFTMessage
from node.network import AsyncNetwork
from node.pbft_node import PBFTNode


async def _start_cluster(
    suite: str = "ecdsa_sha256",
    total_nodes: int = 4,
    base_delay_ms: float = 10.0,
    jitter_ms: float = 2.0,
) -> tuple[AsyncNetwork, CryptoProvider, list[PBFTNode], list[asyncio.Task]]:
    network = AsyncNetwork(base_delay_ms=base_delay_ms, jitter_ms=jitter_ms)
    crypto = CryptoProvider(suite=suite)
    nodes = [
        PBFTNode(
            node_id=i,
            total_nodes=total_nodes,
            network=network,
            crypto=crypto,
        )
        for i in range(total_nodes)
    ]
    tasks = [asyncio.create_task(node.run()) for node in nodes]
    return network, crypto, nodes, tasks


async def _stop_cluster(tasks: list[asyncio.Task]) -> None:
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)

@pytest.mark.parametrize("suite", ["ecdsa_sha256", "sm2_sm3"])
def test_authenticated_finality(suite: str) -> None:
    async def scenario() -> None:
        _, _, nodes, tasks = await _start_cluster(suite=suite)
        try:
            proposed = await nodes[0].propose(
                [{"from": "Moaz", "to": "Ahsan", "amount": 15}]
            )
            assert proposed is not None

            # Pure-Python SM2 verify takes longer than C-backed ECDSA,
            # so use a 5-second timeout to avoid false timeouts.
            committed = await asyncio.gather(
                *(node.wait_for_commit(1, timeout_s=5.0) for node in nodes)
            )
            assert all(committed)

            expected_digest = proposed.digest()
            for node in nodes:
                assert len(node.ledger) == 1
                assert node.ledger[0].digest() == expected_digest
                assert node.rejected_forgeries == 0
        finally:
            await _stop_cluster(tasks)

    asyncio.run(scenario())

def test_forged_signature_rejected() -> None:
    async def scenario() -> None:
        network, _, nodes, tasks = await _start_cluster(suite="ecdsa_sha256")
        try:
            fake_block = Block(
                height=1,
                previous_hash="0" * 64,
                transactions=[{"from": "Attacker", "to": "Attacker", "amount": 999}],
            )
            forged_msg = PBFTMessage(
                msg_type=MessageType.PRE_PREPARE,
                view=0,
                seq=1,
                digest=fake_block.digest(),
                sender_id=0,  # Spoofing the primary
                payload=fake_block,
                signature="deadbeef",  # Valid hex, forged signature
            )

            await network.send(1, forged_msg)
            await asyncio.sleep(0.1)

            assert nodes[1].rejected_forgeries == 1
            assert len(nodes[1].ledger) == 0
            assert (0, 1) not in nodes[1].pre_prepared
            assert len(nodes[1].equivocation_evidence) == 0
        finally:
            await _stop_cluster(tasks)

    asyncio.run(scenario())

def test_split_equivocation_prevents_fork() -> None:
    async def scenario() -> None:
        _, _, nodes, tasks = await _start_cluster(suite="ecdsa_sha256")
        try:
            block_a, block_b = await nodes[0].propose_equivocation(
                txs_a=[{"from": "Moaz", "to": "Ahsan", "amount": 10}],
                txs_b=[{"from": "Moaz", "to": "Mallory", "amount": 10}],
                group_a=[1, 2],
                group_b=[3],
            )

            committed = await asyncio.gather(
                *(node.wait_for_commit(1, timeout_s=0.4) for node in nodes)
            )
            assert committed == [False, False, False, False]

            # Honest replicas received conflicting blocks, yet neither side
            # could gather a 2f + 1 (3-node) quorum to cause a fork.
            assert nodes[1].pre_prepared[(0, 1)] == block_a.digest()
            assert nodes[2].pre_prepared[(0, 1)] == block_a.digest()
            assert nodes[3].pre_prepared[(0, 1)] == block_b.digest()
            for node in nodes:
                assert len(node.ledger) == 0
        finally:
            await _stop_cluster(tasks)

    asyncio.run(scenario())

def test_equivocation_produces_verifiable_fraud_proof() -> None:
    async def scenario() -> None:
        _, crypto, nodes, tasks = await _start_cluster(suite="ecdsa_sha256")
        try:
            # Node 1 is in BOTH groups so it receives two conflicting
            # signed PRE_PREPARE messages for the same (view=0, seq=1).
            await nodes[0].propose_equivocation(
                txs_a=[{"from": "Moaz", "to": "Ahsan", "amount": 10}],
                txs_b=[{"from": "Moaz", "to": "Mallory", "amount": 10}],
                group_a=[1, 2],
                group_b=[1, 3],
            )

            await asyncio.sleep(0.15)

            assert nodes[1].rejected_equivocations == 1
            assert len(nodes[1].equivocation_evidence) == 1

            first_msg, second_msg = nodes[1].equivocation_evidence[0]

            # Both messages target the exact same (view, seq) from Primary 0
            # with two different block digests.
            assert first_msg.view == second_msg.view == 0
            assert first_msg.seq == second_msg.seq == 1
            assert first_msg.sender_id == second_msg.sender_id == 0
            assert first_msg.digest != second_msg.digest

            # Third-party verification: both signatures validly belong to Node 0
            assert crypto.verify(
                0, first_msg.signing_bytes(), first_msg.signature
            )
            assert crypto.verify(
                0, second_msg.signing_bytes(), second_msg.signature
            )
        finally:
            await _stop_cluster(tasks)

    asyncio.run(scenario())