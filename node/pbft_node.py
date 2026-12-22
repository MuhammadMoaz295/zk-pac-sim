import asyncio
import time

from node.messages import Block, MessageType, PBFTMessage
from node.network import AsyncNetwork

class PBFTNode:
    def __init__(
        self, node_id: int, total_nodes: int, network: AsyncNetwork) -> None:
        self.node_id = node_id
        self.total_nodes = total_nodes
        self.network = network

        # Fault tolerance math: n = 3f + 1, quorum = 2f + 1
        self.f = (total_nodes - 1) // 3
        self.quorum = 2 * self.f + 1
        self.inbox = network.register_node(node_id)

        self.view = 0
        self.next_seq = 1
        self.ledger: list[Block] = []
        self.blocks: dict[str, Block] = {}

        # Protocol tracking tables
        self.pre_prepared: dict[tuple[int, int], str] = {}
        self.prepare_votes: dict[tuple[int, int, str], set[int]] = {}
        self.commit_votes: dict[tuple[int, int, str], set[int]] = {}
        self.prepared_slots: set[tuple[int, int]] = set()
        self.committed_slots: set[tuple[int, int]] = set()
        self.committed_at: dict[int, float] = {}

    def primary_id(self) -> int:
        return self.view % self.total_nodes

    def rotate_view(self) -> None:
        self.view += 1

    async def propose(self, transactions: list[dict]) -> Block | None:
        if self.node_id != self.primary_id():
            print(
                f"[Node {self.node_id}] Ignored propose: "
                f"not primary for view {self.view}"
            )
            return None

        previous_hash = self.ledger[-1].digest() if self.ledger else "0" * 64
        seq = self.next_seq
        self.next_seq += 1

        block = Block(
            height=seq,
            previous_hash=previous_hash,
            transactions=transactions,
        )
        msg = PBFTMessage(
            msg_type=MessageType.PRE_PREPARE,
            view=self.view,
            seq=seq,
            digest=block.digest(),
            sender_id=self.node_id,
            payload=block,
        )
        print(
            f"[Node {self.node_id}] PROPOSE seq={seq} digest={msg.digest[:8]}..."
        )
        await self.network.broadcast(msg)
        return block

    async def on_pre_prepare(self, msg: PBFTMessage) -> None:
        if msg.view != self.view:
            return
        if msg.sender_id != self.primary_id():
            return
        if msg.payload is None:
            return
        if msg.payload.digest() != msg.digest:
            return

        slot = (msg.view, msg.seq)
        if slot in self.pre_prepared:
            # Already accepted a digest for this (view, seq) — ignore conflicts
            return

        self.pre_prepared[slot] = msg.digest
        self.blocks[msg.digest] = msg.payload

        prepare_msg = PBFTMessage(
            msg_type=MessageType.PREPARE,
            view=msg.view,
            seq=msg.seq,
            digest=msg.digest,
            sender_id=self.node_id,
        )
        await self.network.broadcast(prepare_msg)
        await self._maybe_prepare(msg.view, msg.seq, msg.digest)

    async def on_prepare(self, msg: PBFTMessage) -> None:
        if msg.view != self.view:
            return
        key = (msg.view, msg.seq, msg.digest)
        self.prepare_votes.setdefault(key, set()).add(msg.sender_id)
        await self._maybe_prepare(msg.view, msg.seq, msg.digest)

    async def _maybe_prepare(self, view: int, seq: int, digest: str) -> None:
        slot = (view, seq)
        key = (view, seq, digest)
        if slot in self.prepared_slots:
            return
        if self.pre_prepared.get(slot) != digest:
            return
        if len(self.prepare_votes.get(key, set())) < self.quorum:
            return

        self.prepared_slots.add(slot)
        commit_msg = PBFTMessage(
            msg_type=MessageType.COMMIT,
            view=view,
            seq=seq,
            digest=digest,
            sender_id=self.node_id,
        )
        await self.network.broadcast(commit_msg)
        await self._maybe_commit(view, seq, digest)

    async def on_commit(self, msg: PBFTMessage) -> None:
        if msg.view != self.view:
            return
        key = (msg.view, msg.seq, msg.digest)
        self.commit_votes.setdefault(key, set()).add(msg.sender_id)
        await self._maybe_commit(msg.view, msg.seq, msg.digest)

    async def _maybe_commit(self, view: int, seq: int, digest: str) -> None:
        slot = (view, seq)
        key = (view, seq, digest)
        if slot in self.committed_slots:
            return
        if slot not in self.prepared_slots:
            return
        if self.pre_prepared.get(slot) != digest:
            return
        if len(self.commit_votes.get(key, set())) < self.quorum:
            return

        self.committed_slots.add(slot)
        block = self.blocks[digest]
        self.ledger.append(block)
        self.committed_at[seq] = time.perf_counter()
        print(
            f"[Node {self.node_id}] COMMITTED seq={seq} "
            f"digest={digest[:8]}... ledger_len={len(self.ledger)}"
        )

    async def run(self) -> None:
        while True:
            msg = await self.inbox.get()
            if msg.msg_type == MessageType.PRE_PREPARE:
                await self.on_pre_prepare(msg)
            elif msg.msg_type == MessageType.PREPARE:
                await self.on_prepare(msg)
            elif msg.msg_type == MessageType.COMMIT:
                await self.on_commit(msg)

    async def wait_for_commit(self, seq: int, timeout_s: float = 2.0) -> bool:
        deadline = time.perf_counter() + timeout_s
        while time.perf_counter() < deadline:
            if seq in self.committed_at:
                return True
            await asyncio.sleep(0.01)
        return False

if __name__ == "__main__":
    async def main() -> None:
        net = AsyncNetwork(base_delay_ms=20.0, jitter_ms=5.0)
        nodes = [PBFTNode(node_id=i, total_nodes=4, network=net) for i in range(4)]
        tasks = [asyncio.create_task(node.run()) for node in nodes]

        # Test 1: Normal 4-node finality
        t0 = time.perf_counter()
        await nodes[0].propose([{"from": "Moaz", "to": "Ahsan", "amount": 10}])
        res_1 = await asyncio.gather(
            *(node.wait_for_commit(1, timeout_s=2.0) for node in nodes)
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000
        digests_1 = {node.ledger[0].digest() for node in nodes if node.ledger}
        print(f"\nBlock 1 committed: {res_1} in {elapsed_ms:.1f} ms")
        print(f"All digests identical?: {len(digests_1) == 1}")
        print(f"Messages sent (Block 1): {net.messages_sent}\n")

        # Test 2: Crash tolerance (f = 1 -> Node 3 goes offline)
        net.offline_nodes.add(3)
        await nodes[0].propose([{"from": "Ahsan", "to": "Moaz", "amount": 5}])
        res_2 = await asyncio.gather(
            *(node.wait_for_commit(2, timeout_s=2.0) for node in nodes[:3])
        )
        print(f"\nBlock 2 committed by online nodes [0,1,2]: {res_2}")
        print(f"Offline Node 3 ledger length: {len(nodes[3].ledger)}")
        print(f"Total messages sent (Blocks 1+2): {net.messages_sent}")

        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    asyncio.run(main())