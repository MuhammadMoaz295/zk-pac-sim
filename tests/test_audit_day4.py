import pytest

from audit.threshold_audit import (
    PRIME,
    AuditEnvelope,
    ThresholdAuditManager,
    reconstruct_secret,
    split_secret,
)
from node.zk_verifier import ZKPolicyVerifier


@pytest.fixture(scope="module")
def mgr() -> ThresholdAuditManager:
    return ThresholdAuditManager(threshold=2, total_auditors=3)


@pytest.fixture(scope="module")
def zk() -> ZKPolicyVerifier:
    return ZKPolicyVerifier()

def test_shamir_all_two_of_three_pairs_reconstruct(
    mgr: ThresholdAuditManager,
) -> None:
    # 1. Verify raw polynomial split & Lagrange interpolation directly
    secret_int = 123456789012345678901234567890
    raw_shares = split_secret(secret_int, threshold=2, num_shares=3)
    assert len(raw_shares) == 3

    for pair in ((0, 1), (0, 2), (1, 2)):
        recovered_int = reconstruct_secret([raw_shares[pair[0]], raw_shares[pair[1]]])
        assert recovered_int == secret_int

    # 2. Verify full AES-GCM envelope recovery for every 2-of-3 auditor quorum
    record = {
        "sender": "Moaz",
        "receiver": "Ahsan",
        "balance": 1000,
        "amount": 250,
        "interest_fee": 0,
    }
    envelope, shares = mgr.create_envelope(record)
    assert mgr.verify_envelope_binding(envelope) is True

    for pair in ((1, 2), (1, 3), (2, 3)):
        recovered = mgr.decrypt_envelope(envelope, [shares[pair[0]], shares[pair[1]]])
        assert recovered == record

    # Passing all 3 shares must also succeed cleanly
    assert mgr.decrypt_envelope(envelope, [shares[1], shares[2], shares[3]]) == record

def test_single_auditor_cannot_decrypt(mgr: ThresholdAuditManager) -> None:
    record = {
        "sender": "Moaz",
        "receiver": "Sara",
        "balance": 500,
        "amount": 100,
        "interest_fee": 0,
    }
    envelope, shares = mgr.create_envelope(record)

    for auditor_id in (1, 2, 3):
        with pytest.raises(ValueError, match="Insufficient shares"):
            mgr.decrypt_envelope(envelope, [shares[auditor_id]])

def test_duplicate_auditor_share_rejected(mgr: ThresholdAuditManager) -> None:
    record = {"sender": "Moaz", "receiver": "Ahsan", "amount": 50}
    envelope, shares = mgr.create_envelope(record)

    # A single rogue auditor tries submitting their own share twice to fake a quorum
    with pytest.raises(ValueError, match="Duplicate auditor share"):
        mgr.decrypt_envelope(envelope, [shares[1], shares[1]])

def test_corrupted_auditor_share_rejected(mgr: ThresholdAuditManager) -> None:
    record = {"sender": "Moaz", "receiver": "Ahsan", "amount": 75}
    envelope, shares = mgr.create_envelope(record)

    # Corrupt Auditor 2's y-value by +1 mod PRIME
    bad_share_2 = (shares[2][0], (shares[2][1] + 1) % PRIME)

    with pytest.raises(
        ValueError,
        match="Reconstructed key is invalid|Decryption failed",
    ):
        mgr.decrypt_envelope(envelope, [shares[1], bad_share_2])

def test_tampered_ciphertext_rejected(mgr: ThresholdAuditManager) -> None:
    record = {"sender": "Moaz", "receiver": "Ahsan", "amount": 200}
    envelope, shares = mgr.create_envelope(record)

    # Flip every bit of the first ciphertext byte while keeping valid hex
    raw_ct = bytearray.fromhex(envelope.ciphertext_hex)
    raw_ct[0] ^= 0xFF
    tampered_hex = bytes(raw_ct).hex()

    # Attack A: Tamper ciphertext without updating audit_tag
    tampered_env = AuditEnvelope(
        nonce_hex=envelope.nonce_hex,
        ciphertext_hex=tampered_hex,
        audit_tag=envelope.audit_tag,
        threshold=envelope.threshold,
        total_auditors=envelope.total_auditors,
    )
    assert mgr.verify_envelope_binding(tampered_env) is False
    with pytest.raises(ValueError, match="does not match audit_tag"):
        mgr.decrypt_envelope(tampered_env, [shares[1], shares[2]])

    # Attack B: Attacker recomputes audit_tag for the tampered ciphertext
    retagged_tag = mgr.compute_audit_tag(
        bytes.fromhex(envelope.nonce_hex), bytes(raw_ct)
    )
    retagged_env = AuditEnvelope(
        nonce_hex=envelope.nonce_hex,
        ciphertext_hex=tampered_hex,
        audit_tag=retagged_tag,
        threshold=envelope.threshold,
        total_auditors=envelope.total_auditors,
    )
    assert mgr.verify_envelope_binding(retagged_env) is True
    with pytest.raises(ValueError, match="Decryption failed"):
        mgr.decrypt_envelope(retagged_env, [shares[1], shares[2]])

def test_end_to_end_zk_and_threshold_audit_binding(
    mgr: ThresholdAuditManager, zk: ZKPolicyVerifier
) -> None:
    record = {
        "sender": "Moaz",
        "receiver": "Ahsan",
        "balance": 1000,
        "amount": 250,
        "interest_fee": 0,
    }

    # Step 1: Client encrypts audit metadata and splits the AES key (2-of-3)
    envelope, shares = mgr.create_envelope(record)
    assert mgr.verify_envelope_binding(envelope) is True

    # Step 2: Client proves compliance in Groth16 bound to envelope.audit_tag
    proof, pub_signals, _ = zk.prove(
        balance=record["balance"],
        amount=record["amount"],
        interest_fee=record["interest_fee"],
        blinding_factor=777888999,
        audit_tag=envelope.audit_tag,
    )

    # Step 3: PBFT validator verifies proof + audit_tag binding without keys
    ok, _ = zk.verify(proof, pub_signals, expected_audit_tag=envelope.audit_tag)
    assert ok is True

    # Step 4: Swapping in a different valid audit envelope breaks verification
    other_envelope, _ = mgr.create_envelope(
        {"sender": "Mallory", "receiver": "Mallory", "balance": 50, "amount": 50}
    )
    ok_swapped, _ = zk.verify(
        proof, pub_signals, expected_audit_tag=other_envelope.audit_tag
    )
    assert ok_swapped is False

    # Step 5: Authorized 2-of-3 auditors decrypt the exact proven fields
    recovered = mgr.decrypt_envelope(envelope, [shares[1], shares[3]])
    assert recovered == record

