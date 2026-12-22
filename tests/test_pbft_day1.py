import asyncio

from node.network import AsyncNetwork
from node.pbft_node import PBFTNode


async def _start_cluster(
    total_nodes: int = 4,
    base_delay_ms: float = 20.0,
    jitter_ms: float = 5.0,
) -> tuple[AsyncNetwork, list[PBFTNode], list[asyncio.Task]]:
    network = AsyncNetwork(base_delay_ms=base_delay_ms, jitter_ms=jitter_ms)
    nodes = [
        PBFTNode(node_id=i, total_nodes=total_nodes, network=network)
        for i in range(total_nodes)
    ]
    tasks = [asyncio.create_task(node.run()) for node in nodes]
    return network, nodes, tasks


async def _stop_cluster(tasks: list[asyncio.Task]) -> None:
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


def test_normal_finality() -> None:
    async def scenario() -> None:
        network, nodes, tasks = await _start_cluster(total_nodes=4)
        try:
            tx_batches = [
                [{"from": "Moaz", "to": "Ahsan", "amount": 10}],
                [{"from": "Ahsan", "to": "Sara", "amount": 4}],
                [{"from": "Sara", "to": "Moaz", "amount": 2}],
            ]

            for seq, txs in enumerate(tx_batches, start=1):
                proposed = await nodes[0].propose(txs)
                assert proposed is not None

                committed = await asyncio.gather(
                    *(node.wait_for_commit(seq, timeout_s=2.0) for node in nodes)
                )
                assert all(committed)

            # Every replica must store all 3 blocks in the exact same hash chain
            expected_chain = [block.digest() for block in nodes[0].ledger]
            assert len(expected_chain) == 3

            for node in nodes:
                assert len(node.ledger) == 3
                assert [block.digest() for block in node.ledger] == expected_chain
                assert node.ledger[0].previous_hash == "0" * 64
                assert node.ledger[1].previous_hash == node.ledger[0].digest()
                assert node.ledger[2].previous_hash == node.ledger[1].digest()

            # 4 online nodes * (4 PRE_PREPARE + 16 PREPARE + 16 COMMIT) = 108
            assert network.messages_sent == 3 * 36
        finally:
            await _stop_cluster(tasks)

    asyncio.run(scenario())


def test_crash_tolerance_one_faulty_node() -> None:
    async def scenario() -> None:
        network, nodes, tasks = await _start_cluster(total_nodes=4)
        try:
            # Node 3 goes offline (f = 1 tolerated fault out of n = 4)
            network.offline_nodes.add(3)

            proposed = await nodes[0].propose(
                [{"from": "Moaz", "to": "Ahsan", "amount": 25}]
            )
            assert proposed is not None

            online_nodes = nodes[:3]
            committed = await asyncio.gather(
                *(node.wait_for_commit(1, timeout_s=2.0) for node in online_nodes)
            )
            assert all(committed)

            # Give any remaining in-flight messages time to settle
            await asyncio.sleep(0.1)

            expected_digest = proposed.digest()
            for node in online_nodes:
                assert len(node.ledger) == 1
                assert node.ledger[0].digest() == expected_digest

            # Offline replica must stay empty
            assert len(nodes[3].ledger) == 0

            # 3 online nodes: 3 PRE_PREPARE + 9 PREPARE + 9 COMMIT = 21
            assert network.messages_sent == 21
        finally:
            await _stop_cluster(tasks)

    asyncio.run(scenario())


def test_safety_under_two_faulty_nodes() -> None:
    async def scenario() -> None:
        network, nodes, tasks = await _start_cluster(total_nodes=4)
        try:
            # Take Nodes 2 and 3 offline -> only 2 nodes reachable (below quorum 3)
            network.offline_nodes.add(2)
            network.offline_nodes.add(3)

            proposed = await nodes[0].propose(
                [{"from": "Moaz", "to": "Ahsan", "amount": 99}]
            )
            assert proposed is not None

            # Both online nodes must time out without finalizing
            committed = await asyncio.gather(
                *(node.wait_for_commit(1, timeout_s=0.5) for node in nodes[:2])
            )
            assert committed == [False, False]

            # Safety invariant: nothing prepared or committed without 2f + 1 votes
            for node in nodes:
                assert len(node.ledger) == 0
                assert (0, 1) not in node.prepared_slots
                assert (0, 1) not in node.committed_slots

            # Nodes 0 and 1 sent PRE_PREPARE (2) + PREPARE (4) = 6,
            # but stalled before broadcasting COMMIT
            assert network.messages_sent == 6
        finally:
            await _stop_cluster(tasks)

    asyncio.run(scenario())