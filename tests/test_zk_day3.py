import pytest

from node.zk_verifier import ZKPolicyVerifier


@pytest.fixture(scope="module")
def zk() -> ZKPolicyVerifier:
    return ZKPolicyVerifier()

def test_compliant_proof_verifies(zk: ZKPolicyVerifier) -> None:
    audit_tag = 123456789
    proof, pub_signals, prove_ms = zk.prove(
        balance=1000,
        amount=250,
        interest_fee=0,
        blinding_factor=987654321,
        audit_tag=audit_tag,
    )

    ok, verify_ms = zk.verify(proof, pub_signals, expected_audit_tag=audit_tag)
    assert ok is True
    assert prove_ms > 0.0
    assert verify_ms > 0.0

    # Circom outputs [commitment, audit_tag]; private values must not appear
    assert len(pub_signals) == 2
    assert pub_signals[1] == str(audit_tag)
    assert "1000" not in pub_signals
    assert "250" not in pub_signals

    # Boundary check: spending exact full balance (balance == amount) is valid
    edge_proof, edge_pub, _ = zk.prove(
        balance=250,
        amount=250,
        interest_fee=0,
        blinding_factor=555666777,
        audit_tag=audit_tag,
    )
    edge_ok, _ = zk.verify(edge_proof, edge_pub, expected_audit_tag=audit_tag)
    assert edge_ok is True

def test_insufficient_balance_rejected(zk: ZKPolicyVerifier) -> None:
    with pytest.raises(ValueError, match="Policy circuit rejected witness"):
        zk.prove(
            balance=100,
            amount=250,
            interest_fee=0,
            blinding_factor=111222333,
            audit_tag=123456789,
        )

def test_zero_amount_rejected(zk: ZKPolicyVerifier) -> None:
    with pytest.raises(ValueError, match="Policy circuit rejected witness"):
        zk.prove(
            balance=1000,
            amount=0,
            interest_fee=0,
            blinding_factor=222333444,
            audit_tag=123456789,
        )

def test_nonzero_interest_fee_rejected(zk: ZKPolicyVerifier) -> None:
    with pytest.raises(ValueError, match="Policy circuit rejected witness"):
        zk.prove(
            balance=1000,
            amount=250,
            interest_fee=5,
            blinding_factor=333444555,
            audit_tag=123456789,
        )

def test_tampered_audit_tag_rejected(zk: ZKPolicyVerifier) -> None:
    real_audit_tag = 123456789
    fake_audit_tag = 999999999

    proof, pub_signals, _ = zk.prove(
        balance=1000,
        amount=250,
        interest_fee=0,
        blinding_factor=444555666,
        audit_tag=real_audit_tag,
    )

    # Attack A: Client attaches a different encrypted audit envelope than proven
    ok_mismatch, mismatch_ms = zk.verify(
        proof, pub_signals, expected_audit_tag=fake_audit_tag
    )
    assert ok_mismatch is False
    assert mismatch_ms == 0.0

    # Attack B: Client edits public_signals[1] to match the fake audit envelope
    tampered_pub_signals = [pub_signals[0], str(fake_audit_tag)]
    ok_forged, verify_ms = zk.verify(
        proof, tampered_pub_signals, expected_audit_tag=fake_audit_tag
    )
    assert ok_forged is False
    assert verify_ms > 0.0


    