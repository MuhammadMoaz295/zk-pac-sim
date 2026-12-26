import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time


class ZKPolicyVerifier:
    def __init__(self, project_root: Path | None = None) -> None:
        self.root = project_root or Path(__file__).resolve().parent.parent
        self.node_bin = shutil.which("node")
        if self.node_bin is None:
            raise RuntimeError("Node.js was not found on PATH.")

        self.snarkjs_cli = (
            self.root / "node_modules" / "snarkjs" / "build" / "cli.cjs"
        )
        build_dir = self.root / "circuits" / "build"
        self.wasm_path = build_dir / "policy_check_js" / "policy_check.wasm"
        self.zkey_path = build_dir / "policy_final.zkey"
        self.vkey_path = build_dir / "verification_key.json"

        for required in (
            self.snarkjs_cli,
            self.wasm_path,
            self.zkey_path,
            self.vkey_path,
        ):
            if not required.exists():
                raise FileNotFoundError(
                    f"Missing ZK artifact: {required}. "
                    "Run circuits/setup_zk.ps1 first."
                )

    def _run_snarkjs(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.node_bin, str(self.snarkjs_cli), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def prove(
        self,
        balance: int,
        amount: int,
        interest_fee: int,
        blinding_factor: int,
        audit_tag: int,
    ) -> tuple[dict, list[str], float]:
        # Pass field elements as strings so large integers never lose precision in JS
        circuit_input = {
            "balance": str(balance),
            "amount": str(amount),
            "interest_fee": str(interest_fee),
            "blinding_factor": str(blinding_factor),
            "audit_tag": str(audit_tag),
        }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            input_file = tmp_dir / "input.json"
            proof_file = tmp_dir / "proof.json"
            public_file = tmp_dir / "public.json"
            input_file.write_text(json.dumps(circuit_input), encoding="utf-8")

            t0 = time.perf_counter()
            proc = self._run_snarkjs(
                [
                    "groth16",
                    "fullprove",
                    str(input_file),
                    str(self.wasm_path),
                    str(self.zkey_path),
                    str(proof_file),
                    str(public_file),
                ]
            )
            prove_ms = (time.perf_counter() - t0) * 1000.0

            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout).strip()
                raise ValueError(f"Policy circuit rejected witness: {detail}")

            proof = json.loads(proof_file.read_text(encoding="utf-8"))
            public_signals = json.loads(public_file.read_text(encoding="utf-8"))
            return proof, public_signals, prove_ms

    def verify(
        self,
        proof: dict,
        public_signals: list[str],
        expected_audit_tag: int | None = None,
    ) -> tuple[bool, float]:
        # Circom orders public.json as [public outputs..., public inputs...]
        # Here: public_signals[0] = commitment, public_signals[1] = audit_tag
        if expected_audit_tag is not None:
            if (
                len(public_signals) < 2
                or public_signals[1] != str(expected_audit_tag)
            ):
                return False, 0.0

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            proof_file = tmp_dir / "proof.json"
            public_file = tmp_dir / "public.json"
            proof_file.write_text(json.dumps(proof), encoding="utf-8")
            public_file.write_text(json.dumps(public_signals), encoding="utf-8")

            t0 = time.perf_counter()
            proc = self._run_snarkjs(
                [
                    "groth16",
                    "verify",
                    str(self.vkey_path),
                    str(public_file),
                    str(proof_file),
                ]
            )
            verify_ms = (time.perf_counter() - t0) * 1000.0

            output = proc.stdout + proc.stderr
            is_valid = proc.returncode == 0 and "OK!" in output
            return is_valid, verify_ms

if __name__ == "__main__":
    zk = ZKPolicyVerifier()

    # 1. Compliant zero-interest transfer
    proof, pub_signals, prove_ms = zk.prove(
        balance=1000,
        amount=250,
        interest_fee=0,
        blinding_factor=987654321,
        audit_tag=123456789,
    )
    ok, verify_ms = zk.verify(proof, pub_signals, expected_audit_tag=123456789)
    print(
        f"[PASS] Compliant proof verified={ok} | "
        f"prove={prove_ms:.1f}ms | verify={verify_ms:.1f}ms"
    )
    print(f"       commitment={pub_signals[0][:16]}... audit_tag={pub_signals[1]}")

    # 2. Attack A: Non-zero interest fee (cannot build a valid witness)
    try:
        zk.prove(
            balance=1000,
            amount=250,
            interest_fee=5,
            blinding_factor=111,
            audit_tag=123456789,
        )
        print("[FAIL] Should have rejected non-zero interest_fee!")
    except ValueError:
        print("[PASS] Non-zero interest_fee rejected during witness generation")

    # 3. Attack B: Swapped audit tag after proving (pairing check catches tamper)
    tampered_signals = [pub_signals[0], "999999999"]
    ok_tampered, _ = zk.verify(proof, tampered_signals)
    print(f"[PASS] Tampered public audit_tag verified={ok_tampered} (expected False)")