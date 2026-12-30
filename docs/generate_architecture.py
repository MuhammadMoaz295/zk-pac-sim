from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch


def _box(
    ax,
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    body: str,
    face: str,
    edge: str,
    title_color: str = "#111111",
) -> None:
    patch = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.012,rounding_size=0.02",
        facecolor=face,
        edgecolor=edge,
        linewidth=1.8,
        zorder=2,
    )
    ax.add_patch(patch)

    # Title anchored near top edge
    ax.text(
        x + w / 2,
        y + h - 0.028,
        title,
        ha="center",
        va="top",
        fontsize=10.0,
        fontweight="bold",
        color=title_color,
        zorder=3,
    )

    # Body anchored below title (prevents overlap regardless of line count)
    ax.text(
        x + w / 2,
        y + h - 0.072,
        body,
        ha="center",
        va="top",
        fontsize=8.3,
        color="#222222",
        linespacing=1.38,
        zorder=3,
    )


def _arrow(
    ax,
    start: tuple[float, float],
    end: tuple[float, float],
    label: str = "",
    color: str = "#333333",
    offset: tuple[float, float] = (0.0, 0.02),
    rad: float = 0.0,
) -> None:
    arr = FancyArrowPatch(
        start,
        end,
        arrowstyle="-|>,head_length=7,head_width=4",
        connectionstyle=f"arc3,rad={rad}",
        color=color,
        linewidth=1.6,
        zorder=4,
    )
    ax.add_patch(arr)
    if label:
        mx = (start[0] + end[0]) / 2 + offset[0]
        my = (start[1] + end[1]) / 2 + offset[1]
        ax.text(
            mx,
            my,
            label,
            ha="center",
            va="center",
            fontsize=8.0,
            fontweight="bold",
            color=color,
            bbox={"facecolor": "white", "edgecolor": "none", "pad": 1.8},
            zorder=5,
        )


def build_diagram(out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(14, 6.8))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Title banner
    ax.text(
        0.5,
        0.97,
        "ZK-PAC: Zero-Knowledge Policy-Auditable Consensus Architecture",
        ha="center",
        va="top",
        fontsize=14,
        fontweight="bold",
        color="#0D1B2A",
    )
    ax.text(
        0.5,
        0.925,
        "Pluggable Groth16 Compliance  |  Crypto-Agile PBFT (ECDSA/SHA-256 & SM2/SM3)  |  (2, 3) Shamir Threshold Audit",
        ha="center",
        va="top",
        fontsize=9.5,
        color="#415A77",
    )

    # Layer 1: Off-Chain Client & ZK Prover (Left)
    _box(
        ax,
        0.02,
        0.50,
        0.27,
        0.27,
        "1. Client Privacy & Audit Seal",
        "Private inputs:\nbalance, amount, interest_fee = 0\n\n"
        "AES-256-GCM encrypt metadata\n"
        "Shamir (2, 3) split over F_(2^521 - 1)\n"
        "audit_tag = SHA-256(nonce || ct)[:31B]",
        face="#E8F1F5",
        edge="#1B4965",
        title_color="#1B4965",
    )
    _box(
        ax,
        0.02,
        0.13,
        0.27,
        0.27,
        "2. Groth16 Compliance Prover",
        "Circom 2 (policy_check.circom)\n"
        "• Num2Bits(64) range checks\n"
        "• balance >= amount & amount >= 1\n"
        "• interest_fee === 0\n"
        "• Poseidon(4) commitment bound\n"
        "  to public audit_tag",
        face="#E9F5EE",
        edge="#2D6A4F",
        title_color="#2D6A4F",
    )

    # Layer 2: Crypto-Agile PBFT Validators (Center)
    _box(
        ax,
        0.36,
        0.13,
        0.31,
        0.64,
        "3. Crypto-Agile PBFT Consensus (n = 3f + 1)",
        "Primary proposes PRE_PREPARE\nwith ZK-PAC Tx (zero plaintext)\n\n"
        "Gate A — CryptoProvider (Fast DoS Guard):\n"
        "• ECDSA/SHA-256 or Chinese SM2/SM3\n"
        "• Rejects forgeries before snarkjs\n"
        "• Stores signed equivocation fraud proofs\n\n"
        "Gate B — Policy & Audit Enforcement:\n"
        "• Commitment replay protection\n"
        "• Verify SHA-256 audit_tag binding\n"
        "• Async Groth16 verify (snarkjs)\n\n"
        "Quorum Finality (2f + 1):\n"
        "PRE_PREPARE -> PREPARE -> COMMIT\n"
        "Deterministic Finalized Ledger",
        face="#FFF8EC",
        edge="#B5651D",
        title_color="#8C4A0E",
    )

    # Layer 3: Threshold Audit Committee (Right)
    _box(
        ax,
        0.74,
        0.50,
        0.24,
        0.27,
        "4. Threshold Auditors (2-of-3)",
        "Auditor 1: Share (1, y1)\n"
        "Auditor 2: Share (2, y2)\n"
        "Auditor 3: Share (3, y3)\n\n"
        "• 1 Auditor alone -> BLOCKED\n"
        "  (zero info on AES key)\n"
        "• Corrupted/duplicate -> REJECTED",
        face="#FDEEEF",
        edge="#9E2A2B",
        title_color="#9E2A2B",
    )
    _box(
        ax,
        0.74,
        0.13,
        0.24,
        0.27,
        "5. Dispute Selective Disclosure",
        "Any 2-of-3 auditors collaborate:\n\n"
        "Lagrange Interpolation at x = 0\n"
        "-> Recover ephemeral AES-256 key\n"
        "-> Decrypt committed AuditEnvelope\n"
        "-> Inspect sender, receiver & amount",
        face="#F3EEF8",
        edge="#5A189A",
        title_color="#5A189A",
    )

    # Arrows connecting layers (routed cleanly outside all boxes)
    _arrow(
        ax,
        (0.155, 0.50),
        (0.155, 0.40),
        label="audit_tag (248-bit)",
        color="#1B4965",
        offset=(0.075, 0.0),
    )
    _arrow(
        ax,
        (0.29, 0.265),
        (0.36, 0.31),
        label="ZK-PAC Tx",
        color="#2D6A4F",
        offset=(0.0, 0.042),
    )
    # Routed cleanly ABOVE Box 3 (from top of Box 1 to top of Box 4)
    _arrow(
        ax,
        (0.155, 0.782),
        (0.86, 0.782),
        label="Encrypted Shamir Key Shares (off-chain)",
        color="#9E2A2B",
        offset=(0.0, 0.056),
        rad=-0.10,
    )
    _arrow(
        ax,
        (0.67, 0.265),
        (0.74, 0.265),
        label="Envelope",
        color="#5A189A",
        offset=(0.0, 0.036),
    )
    _arrow(
        ax,
        (0.86, 0.50),
        (0.86, 0.40),
        label="Any 2 shares",
        color="#5A189A",
        offset=(0.06, 0.0),
    )

    # Footer note
    ax.text(
        0.5,
        0.045,
        "zk-pac-sim v0.1.0-prototype  |  24 automated pytest checks (consensus, SM2/SM3, Groth16, Shamir, 4 adversarial attacks)",
        ha="center",
        va="center",
        fontsize=8.5,
        color="#555555",
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    out = Path(__file__).resolve().parent / "architecture.png"
    build_diagram(out)
    print(f"Exported: {out}")