import asyncio
import random

from node.messages import PBFTMessage


class AsyncNetwork:
    def __init__(self, base_delay_ms: float = 20.0, jitter_ms: float = 5.0) -> None:
        self.inboxes: dict[int, asyncio.Queue[PBFTMessage]] = {}
        self.base_delay_ms = base_delay_ms
        self.jitter_ms = jitter_ms
        self.offline_nodes: set[int] = set()
        self.messages_sent: int = 0
        self._pending_tasks: set[asyncio.Task] = set()

    def register_node(self, node_id: int) -> asyncio.Queue[PBFTMessage]:
        inbox: asyncio.Queue[PBFTMessage] = asyncio.Queue()
        self.inboxes[node_id] = inbox
        return inbox

    async def _deliver(
        self, target_id: int, msg: PBFTMessage, delay_s: float
    ) -> None:
        await asyncio.sleep(delay_s)
        if target_id not in self.offline_nodes:
            await self.inboxes[target_id].put(msg)

    async def send(self, target_id: int, msg: PBFTMessage) -> None:
        if msg.sender_id in self.offline_nodes or target_id in self.offline_nodes:
            return
        if target_id not in self.inboxes:
            return

        min_delay = max(0.0, self.base_delay_ms - self.jitter_ms)
        max_delay = self.base_delay_ms + self.jitter_ms
        delay_s = random.uniform(min_delay, max_delay) / 1000.0

        self.messages_sent += 1
        task = asyncio.create_task(self._deliver(target_id, msg, delay_s))
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)

    async def broadcast(self, msg: PBFTMessage, include_self: bool = True) -> None:
        for node_id in list(self.inboxes.keys()):
            if not include_self and node_id == msg.sender_id:
                continue
            await self.send(node_id, msg)


if __name__ == "__main__":
    from node.messages import Block, MessageType

    async def main() -> None:
        net = AsyncNetwork(base_delay_ms=20.0, jitter_ms=5.0)
        inbox_0 = net.register_node(0)
        inbox_1 = net.register_node(1)
        inbox_2 = net.register_node(2)

        # Simulate Node 2 being offline
        net.offline_nodes.add(2)

        block = Block(
            height=1,
            previous_hash="0" * 64,
            transactions=[{"from": "Moaz", "to": "Ahsan", "amount": 10}],
        )
        msg = PBFTMessage(
            msg_type=MessageType.PRE_PREPARE,
            view=0,
            seq=1,
            digest=block.digest(),
            sender_id=0,
            payload=block,
        )

        await net.broadcast(msg)
        print("Messages scheduled:", net.messages_sent)

        received_0 = await asyncio.wait_for(inbox_0.get(), timeout=1.0)
        received_1 = await asyncio.wait_for(inbox_1.get(), timeout=1.0)
        print(f"Node 0 received: {received_0.msg_type.value} seq={received_0.seq}")
        print(f"Node 1 received: {received_1.msg_type.value} seq={received_1.seq}")
        print("Node 2 inbox empty?:", inbox_2.empty())

    asyncio.run(main())