from dataclasses import dataclass
from enum import Enum
import hashlib
import json

class MessageType(Enum):
    PRE_PREPARE = "PRE_PREPARE"
    PREPARE = "PREPARE"
    COMMIT = "COMMIT"
    VIEW_CHANGE = "VIEW_CHANGE"

@dataclass
class Block:
    height: int
    previous_hash: str
    transactions: list[dict]

    def digest(self) -> str:
        block_data = {
        "height": self.height,
        "previous_hash": self.previous_hash,
        "transactions": self.transactions
    }
        encoded = json.dumps(block_data, sort_keys=True).encode()
        return hashlib.sha256(encoded).hexdigest()

@dataclass
class PBFTMessage:
    msg_type: MessageType
    view: int
    seq: int
    digest: str
    sender_id: int
    payload: Block | None = None
    signature: str = ""

    def signing_bytes(self) -> bytes:
        data = {
            "msg_type": self.msg_type.value,
            "view": self.view,
            "seq": self.seq,
            "digest": self.digest,
            "sender_id": self.sender_id,
        }
        return json.dumps(data, sort_keys=True).encode("utf-8")

if __name__ == "__main__":
    sample_tx = [{"from": "Moaz", "to": "Ahsan", "amount": 10}]
    block = Block(height = 1, previous_hash = "0" * 64, transactions = sample_tx)
    print("Block Digest:", block.digest())

    reordered_tx = [{"amount": 10, "to": "Ahsan", "from": "Moaz"}]
    block_reordered = Block(height=1, previous_hash="0" * 64, transactions=reordered_tx)
    print("Same digest?:", block.digest() == block_reordered.digest())

    msg = PBFTMessage(
        msg_type=MessageType.PRE_PREPARE,
        view=0,
        seq=1,
        digest=block.digest(),
        sender_id=1,
        payload=block
    )
    print("Message Type:", msg.msg_type.value)
    print("Sender ID:", msg.sender_id)
