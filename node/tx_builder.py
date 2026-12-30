from dataclasses import asdict
import secrets

from audit.threshold_audit import AuditEnvelope, ThresholdAuditManager
from node.zk_verifier import ZKPolicyVerifier


def build_zk_pac_tx(
    sender: str,
    receiver: str,
    balance: int,
    amount: int,
    interest_fee: int,
    zk_verifier: ZKPolicyVerifier,
    audit_manager: ThresholdAuditManager,
) -> tuple[dict, dict[int, tuple[int, int]], float]:
    audit_record = {
        "sender": sender,
        "receiver": receiver,
        "balance": balance,
        "amount": amount,
        "interest_fee": interest_fee,
    }
    envelope, auditor_shares = audit_manager.create_envelope(audit_record)

    blinding_factor = secrets.randbits(248)
    proof, public_signals, prove_ms = zk_verifier.prove(
        balance=balance,
        amount=amount,
        interest_fee=interest_fee,
        blinding_factor=blinding_factor,
        audit_tag=envelope.audit_tag,
    )

    tx = {
        "zk_proof": proof,
        "public_signals": public_signals,
        "audit_envelope": asdict(envelope),
    }
    return tx, auditor_shares, prove_ms


def envelope_from_tx(tx: dict) -> AuditEnvelope:
    env_data = tx["audit_envelope"]
    if not isinstance(env_data, dict):
        raise TypeError("audit_envelope must be a dictionary.")
    return AuditEnvelope(
        nonce_hex=str(env_data["nonce_hex"]),
        ciphertext_hex=str(env_data["ciphertext_hex"]),
        audit_tag=int(env_data["audit_tag"]),
        threshold=int(env_data["threshold"]),
        total_auditors=int(env_data["total_auditors"]),
    )