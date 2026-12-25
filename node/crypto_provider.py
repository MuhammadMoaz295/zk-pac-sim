import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from pysmx.SM2 import Sign as sm2_sign
from pysmx.SM2 import Verify as sm2_verify
from pysmx.SM2 import generate_keypair as sm2_generate_keypair


class CryptoProvider:
    def __init__(self, suite: str = "ecdsa_sha256") -> None:
        if suite not in ("ecdsa_sha256", "sm2_sm3"):
            raise ValueError(f"Unsupported crypto suite: {suite}")
        self.suite = suite
        self._private_keys: dict[int, object] = {}
        self._public_keys: dict[int, object] = {}

    def register_node(self, node_id: int) -> None:
        if self.suite == "ecdsa_sha256":
            priv = ec.generate_private_key(ec.SECP256R1())
            self._private_keys[node_id] = priv
            self._public_keys[node_id] = priv.public_key()
        else:
            kp = sm2_generate_keypair()
            self._private_keys[node_id] = kp.privateKey
            self._public_keys[node_id] = kp.publicKey

    def hash_hex(self, data: bytes) -> str:
        algo = hashes.SHA256() if self.suite == "ecdsa_sha256" else hashes.SM3()
        digest = hashes.Hash(algo)
        digest.update(data)
        return digest.finalize().hex()

    def sign(self, node_id: int, data: bytes) -> str:
        priv = self._private_keys[node_id]
        if self.suite == "ecdsa_sha256":
            sig_bytes = priv.sign(data, ec.ECDSA(hashes.SHA256()))
            return sig_bytes.hex()

        # Generate a fresh 256-bit random nonce per SM2 signature (never reuse!)
        nonce_hex = secrets.token_hex(32)
        sig_bytes = sm2_sign(data.hex(), priv, nonce_hex, 64)
        return sig_bytes.hex()

    def verify(self, node_id: int, data: bytes, signature_hex: str) -> bool:
        pub = self._public_keys.get(node_id)
        if pub is None or not signature_hex:
            return False
        try:
            sig_bytes = bytes.fromhex(signature_hex)
        except ValueError:
            return False

        if self.suite == "ecdsa_sha256":
            try:
                pub.verify(sig_bytes, data, ec.ECDSA(hashes.SHA256()))
                return True
            except InvalidSignature:
                return False

        return bool(sm2_verify(sig_bytes, data.hex(), pub, 64))

if __name__ == "__main__":
    sample = b"zk-pac-sim:view=0:seq=1:digest=abc"
    for suite_name in ("ecdsa_sha256", "sm2_sm3"):
        cp = CryptoProvider(suite=suite_name)
        cp.register_node(0)
        digest = cp.hash_hex(sample)
        sig = cp.sign(0, sample)
        print(f"[{suite_name}] hash={digest[:12]}... len={len(digest)}")
        print(f"[{suite_name}] valid={cp.verify(0, sample, sig)}")
        print(f"[{suite_name}] tampered={cp.verify(0, sample + b'x', sig)}")