from dataclasses import dataclass
import hashlib
import json
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PRIME = (1 <<521) - 1
AAD_CONTEXT = b"zk-pac-audit-v1"

def split_secret(
    secret_int: int, threshold: int = 2, num_shares: int = 3) -> list[tuple[int, int]]:
    if threshold < 1 or threshold > num_shares:
        raise ValueError("Threshold must satisfy 1 <= threshold <= num_shares.")
    if not (0 <= secret_int < PRIME):
        raise ValueError("Secret integer must be in [0, PRIME).")

    
    coeffs = [secret_int] + [
        secrets.randbelow(PRIME) for _ in range(threshold - 1)
    ]

    shares: list[tuple[int, int]] = []
    for x in range(1, num_shares + 1):
        y = 0
        for coeff in reversed(coeffs):
            y = (y * x + coeff) % PRIME
        shares.append((x, y))
    return shares


def reconstruct_secret(shares: list[tuple[int, int]]) -> int:
    if not shares:
        raise ValueError("At least one share is required to reconstruct.")

    xs = [x for x, _ in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("Duplicate auditor share x-coordinates detected.")
    if any(x <= 0 or x >= PRIME for x in xs):
        raise ValueError("Share x-coordinates must lie in [1, PRIME - 1].")

    secret = 0
    for i, (x_i, y_i) in enumerate(shares):
        num = 1
        denom = 1
        for j, (x_j, _) in enumerate(shares):
            if i == j:
                continue
            num = (num * x_j) % PRIME
            denom = (denom * (x_j - x_i)) % PRIME

        lagrange_coeff = (num * pow(denom, -1, PRIME)) % PRIME
        secret = (secret + y_i * lagrange_coeff) % PRIME

    return secret

@dataclass
class AuditEnvelope:
    nonce_hex: str
    ciphertext_hex: str
    audit_tag: int
    threshold: int = 2
    total_auditors: int = 3


class ThresholdAuditManager:
    def __init__(self, threshold: int = 2, total_auditors: int = 3) -> None:
        if threshold < 2 or threshold > total_auditors:
            raise ValueError("Require 2 <= threshold <= total_auditors.")
        self.threshold = threshold
        self.total_auditors = total_auditors

    @staticmethod
    def compute_audit_tag(nonce: bytes, ciphertext: bytes) -> int:
        digest = hashlib.sha256(nonce + ciphertext).digest()
        return int.from_bytes(digest[:31], "big")

    def create_envelope(
        self, audit_record: dict) -> tuple[AuditEnvelope, dict[int, tuple[int, int]]]:
        aes_key = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)
        plaintext = json.dumps(audit_record, sort_keys=True).encode("utf-8")

        ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, AAD_CONTEXT)
        audit_tag = self.compute_audit_tag(nonce, ciphertext)

        key_int = int.from_bytes(aes_key, "big")
        raw_shares = split_secret(
            key_int, threshold=self.threshold, num_shares=self.total_auditors
        )
        auditor_shares = {x: (x, y) for x, y in raw_shares}

        envelope = AuditEnvelope(
            nonce_hex=nonce.hex(),
            ciphertext_hex=ciphertext.hex(),
            audit_tag=audit_tag,
            threshold=self.threshold,
            total_auditors=self.total_auditors,
        )
        return envelope, auditor_shares

    def verify_envelope_binding(self, envelope: AuditEnvelope) -> bool:
        try:
            nonce = bytes.fromhex(envelope.nonce_hex)
            ciphertext = bytes.fromhex(envelope.ciphertext_hex)
        except ValueError:
            return False
        expected_tag = self.compute_audit_tag(nonce, ciphertext)
        return expected_tag == envelope.audit_tag

    def decrypt_envelope(
        self,
        envelope: AuditEnvelope,
        provided_shares: list[tuple[int, int]],) -> dict:
        if len(provided_shares) < envelope.threshold:
            raise ValueError(
                f"Insufficient shares: need at least {envelope.threshold}, "
                f"got {len(provided_shares)}."
            )
        if not self.verify_envelope_binding(envelope):
            raise ValueError("Envelope ciphertext does not match audit_tag.")

        key_int = reconstruct_secret(provided_shares[: envelope.threshold])
        try:
            aes_key = key_int.to_bytes(32, "big")
        except OverflowError as exc:
            raise ValueError(
                "Reconstructed key is invalid (corrupted auditor shares)."
            ) from exc

        nonce = bytes.fromhex(envelope.nonce_hex)
        ciphertext = bytes.fromhex(envelope.ciphertext_hex)
        try:
            plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, AAD_CONTEXT)
        except InvalidTag as exc:
            raise ValueError(
                "Decryption failed: corrupted shares or tampered ciphertext."
            ) from exc

        return json.loads(plaintext.decode("utf-8"))

if __name__ == "__main__":
    mgr = ThresholdAuditManager(threshold=2, total_auditors=3)
    record = {
        "sender": "Moaz",
        "receiver": "Ahsan",
        "balance": 1000,
        "amount": 250,
        "interest_fee": 0,
    }

    envelope, shares = mgr.create_envelope(record)
    print(f"Envelope created | audit_tag={str(envelope.audit_tag)[:18]}...")
    print(f"Binding valid?: {mgr.verify_envelope_binding(envelope)}")

    try:
        mgr.decrypt_envelope(envelope, [shares[1]])
        print("[FAIL] Single auditor should not decrypt!")
    except ValueError as err:
        print(f"[PASS] Single auditor blocked: {err}")

    for pair in ((1, 2), (1, 3), (2, 3)):
        recovered = mgr.decrypt_envelope(envelope, [shares[pair[0]], shares[pair[1]]])
        assert recovered == record
        print(f"[PASS] Auditors {pair} recovered: {recovered}")

    bad_share = (2, (shares[2][1] + 1) % PRIME)
    try:
        mgr.decrypt_envelope(envelope, [shares[1], bad_share])
        print("[FAIL] Corrupted share should not decrypt!")
    except ValueError as err:
        print(f"[PASS] Corrupted share rejected: {err}")