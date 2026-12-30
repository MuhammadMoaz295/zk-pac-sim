import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


def _safe_log_yerr(
    means: list[float], stds: list[float]
) -> list[list[float]]:
    # Prevent symmetric mean - std error bars from hitting <= 0 on log axes
    lower = [min(s, m * 0.5) for m, s in zip(means, stds)]
    return [lower, stds]


def plot_latency_and_messages(data: dict, docs_dir: Path) -> Path:
    ns = data["cluster_sizes"]
    baseline = [row["finality_ms"] for row in data["scaling"]["baseline_ecdsa"]]
    zk_ecdsa = [row["finality_ms"] for row in data["scaling"]["zkpac_ecdsa"]]
    zk_sm2 = [row["finality_ms"] for row in data["scaling"]["zkpac_sm2"]]
    msgs = [row["messages_sent"] for row in data["scaling"]["baseline_ecdsa"]]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.8))

    # Panel A: Consensus Finality Latency vs. Cluster Size
    ax1.plot(
        ns, baseline, marker="o", linewidth=2.2, label="Baseline PBFT (ECDSA)"
    )
    ax1.plot(
        ns, zk_ecdsa, marker="s", linewidth=2.2, label="ZK-PAC (ECDSA + Groth16)"
    )
    ax1.plot(
        ns,
        zk_sm2,
        marker="^",
        linewidth=2.2,
        linestyle="--",
        label="ZK-PAC (SM2/SM3 + Groth16)",
    )
    ax1.set_title("Block Finality Latency vs. Cluster Size", fontweight="bold")
    ax1.set_xlabel("Validator Count (n = 3f + 1)")
    ax1.set_ylabel("Finality Latency (ms)")
    ax1.set_xticks(ns)
    max_lat = max(max(baseline), max(zk_ecdsa), max(zk_sm2))
    ax1.set_ylim(bottom=0, top=max_lat * 1.14)
    ax1.grid(True, linestyle=":", alpha=0.6)
    ax1.legend(frameon=True)

    # Panel B: PBFT Quadratic Message Complexity (n + 2n^2)
    bars = ax2.bar(ns, msgs, width=1.6, color="#2E6F95", alpha=0.88)
    ax2.set_title(
        "Consensus Messages per Block (n + 2n², All Modes)", fontweight="bold"
    )
    ax2.set_xlabel("Validator Count (n = 3f + 1)")
    ax2.set_ylabel("Messages Broadcast per Block")
    ax2.set_xticks(ns)
    ax2.set_ylim(top=max(msgs) * 1.16)
    ax2.grid(True, axis="y", linestyle=":", alpha=0.6)

    label_offset = max(msgs) * 0.02
    for bar, count in zip(bars, msgs):
        ax2.text(
            bar.get_x() + bar.get_width() / 2.0,
            bar.get_height() + label_offset,
            str(count),
            ha="center",
            va="bottom",
            fontsize=9,
            fontweight="bold",
        )

    plt.tight_layout()
    out_file = docs_dir / "latency_scaling.png"
    fig.savefig(out_file, dpi=300, bbox_inches="tight")
    plt.close(fig)
    return out_file


def plot_component_breakdown(data: dict, docs_dir: Path) -> Path:
    comp = data["components"]
    ecdsa = comp["crypto_suites"]["ecdsa_sha256"]
    sm2 = comp["crypto_suites"]["sm2_sm3"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.8))
    err_style = {"elinewidth": 1.4, "capthick": 1.4}

    # Panel A: Per-Transaction ZK + Threshold Audit Overhead (log scale)
    zk_labels = [
        "Groth16\nProve",
        "Groth16\nVerify",
        "Audit Seal\n(2,3) Split",
        "Audit Decrypt\n(2-of-3)",
    ]
    zk_means = [
        comp["zk_prove_mean_ms"],
        comp["zk_verify_mean_ms"],
        comp["audit_seal_mean_ms"],
        comp["audit_decrypt_mean_ms"],
    ]
    zk_stds = [
        comp["zk_prove_std_ms"],
        comp["zk_verify_std_ms"],
        comp["audit_seal_std_ms"],
        comp["audit_decrypt_std_ms"],
    ]
    zk_yerr = _safe_log_yerr(zk_means, zk_stds)
    colors_a = ["#1B4965", "#2D6A4F", "#E09F3E", "#9E2A2B"]

    bars_a = ax1.bar(
        zk_labels,
        zk_means,
        yerr=zk_yerr,
        capsize=4,
        error_kw=err_style,
        color=colors_a,
        alpha=0.9,
    )
    ax1.set_yscale("log")
    ax1.set_title(
        "Per-Transaction ZK & Audit Latency (Log Scale)", fontweight="bold"
    )
    ax1.set_ylabel("Latency (ms, log scale)")
    ax1.grid(True, axis="y", linestyle=":", alpha=0.6)
    min_a = min(m - low for m, low in zip(zk_means, zk_yerr[0]))
    max_a = max(m + s for m, s in zip(zk_means, zk_stds))
    ax1.set_ylim(bottom=max(min_a * 0.5, 1e-4), top=max_a * 2.8)

    for bar, val, std in zip(bars_a, zk_means, zk_stds):
        label = f"{val:.1f} ms" if val >= 1.0 else f"{val:.3f} ms"
        ax1.text(
            bar.get_x() + bar.get_width() / 2.0,
            (val + std) * 1.25,
            label,
            ha="center",
            va="bottom",
            fontsize=9,
            fontweight="bold",
        )

    # Panel B: ECDSA/SHA-256 (OpenSSL C) vs. SM2/SM3 (Pure Python)
    sig_labels = ["ECDSA\nSign", "ECDSA\nVerify", "SM2\nSign", "SM2\nVerify"]
    sig_means = [
        ecdsa["sign_mean_ms"],
        ecdsa["verify_mean_ms"],
        sm2["sign_mean_ms"],
        sm2["verify_mean_ms"],
    ]
    sig_stds = [
        ecdsa["sign_std_ms"],
        ecdsa["verify_std_ms"],
        sm2["sign_std_ms"],
        sm2["verify_std_ms"],
    ]
    sig_yerr = _safe_log_yerr(sig_means, sig_stds)
    colors_b = ["#3A86FF", "#3A86FF", "#FB5607", "#FB5607"]

    bars_b = ax2.bar(
        sig_labels,
        sig_means,
        yerr=sig_yerr,
        capsize=4,
        error_kw=err_style,
        color=colors_b,
        alpha=0.9,
    )
    ax2.set_yscale("log")
    ax2.set_title(
        "Crypto Agility Cost: ECDSA vs. SM2 (Log Scale)", fontweight="bold"
    )
    ax2.set_ylabel("Latency (ms, log scale)")
    ax2.grid(True, axis="y", linestyle=":", alpha=0.6)
    min_b = min(m - low for m, low in zip(sig_means, sig_yerr[0]))
    max_b = max(m + s for m, s in zip(sig_means, sig_stds))
    ax2.set_ylim(bottom=max(min_b * 0.5, 1e-4), top=max_b * 2.2)

    for bar, val, std in zip(bars_b, sig_means, sig_stds):
        label = f"{val:.2f} ms" if val >= 1.0 else f"{val:.3f} ms"
        ax2.text(
            bar.get_x() + bar.get_width() / 2.0,
            (val + std) * 1.25,
            label,
            ha="center",
            va="bottom",
            fontsize=9,
            fontweight="bold",
        )

    plt.tight_layout()
    if any(
        s > m * 0.5
        for m, s in zip(zk_means + sig_means, zk_stds + sig_stds)
    ):
        fig.text(
            0.5,
            -0.02,
            "Error bars show ±1 SD (lower whisker clipped at 0.5× mean on log scale).",
            ha="center",
            va="top",
            fontsize=8,
            color="#555555",
        )

    out_file = docs_dir / "crypto_zk_breakdown.png"
    fig.savefig(out_file, dpi=300, bbox_inches="tight")
    plt.close(fig)
    return out_file


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    results_path = root / "benchmarks" / "results.json"
    docs_dir = root / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)

    data = json.loads(results_path.read_text(encoding="utf-8"))
    f1 = plot_latency_and_messages(data, docs_dir)
    f2 = plot_component_breakdown(data, docs_dir)
    print(f"Exported: {f1}")
    print(f"Exported: {f2}")