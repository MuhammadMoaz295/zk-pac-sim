import asyncio
import time

from audit.threshold_audit import ThresholdAuditManager
from node.crypto_provider import CryptoProvider
from node.messages import Block, MessageType, PBFTMessage
from node.network import AsyncNetwork
from node.tx_builder import envelope_from_tx
from node.zk_verifier import ZKPolicyVerifier


class PBFTNode:
    def __init__(
        self,
        node_id: int,
        total_nodes: int,
        network: AsyncNetwork,
        crypto: CryptoProvider | None = None,
        zk_verifier: ZKPolicyVerifier | None = None,
        audit_manager: ThresholdAuditManager | None = None,
    ) -> None:
        self.node_id = node_id
        self.total_nodes = total_nodes
        self.network = network
        self.crypto = crypto
        if self.crypto is not None:
            self.crypto.register_node(node_id)

        self.f = (total_nodes - 1) // 3
        self.quorum = 2 * self.f + 1
        self.inbox = network.register_node(node_id)

        self.view = 0
        self.next_seq = 1
        self.ledger: list[Block] = []
        self.blocks: dict[str, Block] = {}

        self.pre_prepared: dict[tuple[int, int], str] = {}
        self.prepare_votes: dict[tuple[int, int, str], set[int]] = {}
        self.commit_votes: dict[tuple[int, int, str], set[int]] = {}
        self.prepared_slots: set[tuple[int, int]] = set()
        self.committed_slots: set[tuple[int, int]] = set()
        self.committed_at: dict[int, float] = {}

        # Day-2 authentication & equivocation tracking
        self.signed_pre_prepares: dict[tuple[int, int], PBFTMessage] = {}
        self.equivocation_evidence: list[tuple[PBFTMessage, PBFTMessage]] = []
        self.rejected_forgeries: int = 0
        self.rejected_equivocations: int = 0

        self.zk_verifier = zk_verifier
        self.audit_manager = audit_manager
        self.rejected_policy_blocks: int = 0
        self.seen_commitments: set[str] = set()
        self.zk_verify_times_ms: list[float] = []

    def primary_id(self) -> int:
        return self.view % self.total_nodes

    def rotate_view(self) -> None:
        self.view += 1

    def _sign_msg(self, msg: PBFTMessage) -> PBFTMessage:
        if self.crypto is not None:
            msg.signature = self.crypto.sign(self.node_id, msg.signing_bytes())
        return msg

    def _verify_msg(self, msg: PBFTMessage) -> bool:
        if self.crypto is None:
            return True
        return self.crypto.verify(
            msg.sender_id, msg.signing_bytes(), msg.signature
        )

    async def _verify_block_policies(self, block: Block) -> bool:
        if self.zk_verifier is None and self.audit_manager is None:
            return True
        if not block.transactions:
            return False

        batch_commitments: set[str] = set()
        for tx in block.transactions:
            if not isinstance(tx, dict):
                return False
            if not {"zk_proof", "public_signals", "audit_envelope"}.issubset(
                tx.keys()
            ):
                return False

            pub_signals = tx["public_signals"]
            if not isinstance(pub_signals, list) or len(pub_signals) < 2:
                return False

            commitment = str(pub_signals[0])
            if (
                commitment in self.seen_commitments
                or commitment in batch_commitments
            ):
                return False

            try:
                envelope = envelope_from_tx(tx)
            except (KeyError, TypeError, ValueError):
                return False

            if self.audit_manager is not None:
                if not self.audit_manager.verify_envelope_binding(envelope):
                    return False

            if self.zk_verifier is not None:
                ok, verify_ms = await asyncio.to_thread(
                    self.zk_verifier.verify,
                    tx["zk_proof"],
                    pub_signals,
                    envelope.audit_tag,
                )
                self.zk_verify_times_ms.append(verify_ms)
                if not ok:
                    return False

            batch_commitments.add(commitment)

        return True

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
        msg = self._sign_msg(msg)
        await self.network.broadcast(msg)
        return block

    async def propose_equivocation(
        self,
        txs_a: list[dict],
        txs_b: list[dict],
        group_a: list[int],
        group_b: list[int],
    ) -> tuple[Block, Block]:
        previous_hash = self.ledger[-1].digest() if self.ledger else "0" * 64
        seq = self.next_seq
        self.next_seq += 1

        block_a = Block(
            height=seq, previous_hash=previous_hash, transactions=txs_a
        )
        block_b = Block(
            height=seq, previous_hash=previous_hash, transactions=txs_b
        )

        msg_a = self._sign_msg(
            PBFTMessage(
                msg_type=MessageType.PRE_PREPARE,
                view=self.view,
                seq=seq,
                digest=block_a.digest(),
                sender_id=self.node_id,
                payload=block_a,
            )
        )
        msg_b = self._sign_msg(
            PBFTMessage(
                msg_type=MessageType.PRE_PREPARE,
                view=self.view,
                seq=seq,
                digest=block_b.digest(),
                sender_id=self.node_id,
                payload=block_b,
            )
        )

        for target in group_a:
            await self.network.send(target, msg_a)
        for target in group_b:
            await self.network.send(target, msg_b)

        return block_a, block_b

    async def on_pre_prepare(self, msg: PBFTMessage) -> None:
        if not self._verify_msg(msg):
            self.rejected_forgeries += 1
            return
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
            if self.pre_prepared[slot] != msg.digest:
                self.rejected_equivocations += 1
                first_msg = self.signed_pre_prepares.get(slot)
                if first_msg is not None:
                    self.equivocation_evidence.append((first_msg, msg))
                print(
                    f"[Node {self.node_id}] EQUIVOCATION DETECTED "
                    f"view={msg.view} seq={msg.seq} primary={msg.sender_id}"
                )
            return

        if not await self._verify_block_policies(msg.payload):
            self.rejected_policy_blocks += 1
            print(
                f"[Node {self.node_id}] REJECTED POLICY BLOCK "
                f"view={msg.view} seq={msg.seq}"
            )
            return

        self.pre_prepared[slot] = msg.digest
        self.signed_pre_prepares[slot] = msg
        self.blocks[msg.digest] = msg.payload

        prepare_msg = self._sign_msg(
            PBFTMessage(
                msg_type=MessageType.PREPARE,
                view=msg.view,
                seq=msg.seq,
                digest=msg.digest,
                sender_id=self.node_id,
            )
        )
        await self.network.broadcast(prepare_msg)
        await self._maybe_prepare(msg.view, msg.seq, msg.digest)

    async def on_prepare(self, msg: PBFTMessage) -> None:
        if not self._verify_msg(msg):
            self.rejected_forgeries += 1
            return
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
        commit_msg = self._sign_msg(commit_msg)
        await self.network.broadcast(commit_msg)
        await self._maybe_commit(view, seq, digest)

    async def on_commit(self, msg: PBFTMessage) -> None:
        if not self._verify_msg(msg):
            self.rejected_forgeries += 1
            return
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
        for tx in block.transactions:
            if isinstance(tx, dict) and isinstance(
                tx.get("public_signals"), list
            ):
                if tx["public_signals"]:
                    self.seen_commitments.add(str(tx["public_signals"][0]))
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

        sm2_net = AsyncNetwork(base_delay_ms=10.0, jitter_ms=2.0)
        cp = CryptoProvider("sm2_sm3")
        sm2_nodes = [
            PBFTNode(node_id=i, total_nodes=4, network=sm2_net, crypto=cp)
            for i in range(4)
        ]
        sm2_tasks = [asyncio.create_task(n.run()) for n in sm2_nodes]
        await sm2_nodes[0].propose(
            [{"from": "Moaz", "to": "Ahsan", "amount": 10}]
        )
        sm2_ok = await asyncio.gather(
            *(n.wait_for_commit(1, timeout_s=2.0) for n in sm2_nodes)
        )
        print(f"\nSM2/SM3 committed: {sm2_ok}")

        for task in sm2_tasks:
            task.cancel()
        await asyncio.gather(*sm2_tasks, return_exceptions=True)

    asyncio.run(main())