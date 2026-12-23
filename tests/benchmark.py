"""Performance benchmark suite for PassVolt.

Runs controlled, reproducible experiments:
1. KDF Comparison: Argon2id (Low, Default, High OWASP profiles) vs PBKDF2-HMAC-SHA256 (600,000 iter)
2. AES-256-GCM Vault Scaling: 10, 100, 500, 1000, and 5000 entries (30 repetitions each)
3. Master Password Change (DEK Re-wrap) Overhead: 10 vs 1000 vs 5000 entries

Outputs CSV datasets, JSON summary (including machine specs), and IEEE-ready PNG plots to results/.
"""

from __future__ import annotations

import csv
import json
import os
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from importlib import metadata as importlib_metadata
from pathlib import Path

import cryptography
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.crypto import (
    Argon2Params,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    create_envelope,
    derive_kek,
    derive_key_pbkdf2_sha256,
    generate_key,
    generate_salt,
    rewrap_dek,
)
from src.vault import CredentialEntry

RESULTS_DIR = PROJECT_ROOT / "results"


def _collect_environment() -> dict[str, object]:
    return {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "machine": platform.machine(),
        "processor": platform.processor() or "Unknown",
        "cpu_count_logical": os.cpu_count(),
        "python_version": platform.python_version(),
        "cryptography_version": cryptography.__version__,
        "argon2_cffi_version": importlib_metadata.version("argon2-cffi"),
    }


def _make_payload(num_entries: int) -> bytes:
    entries = [
        CredentialEntry(
            title=f"Service Account {i:04d}",
            username=f"user{i:04d}@example.org",
            password=f"P@ssw0rd!{i:04d}#Secure99",
            url=f"https://service{i:04d}.example.org/login",
            notes="Standard benchmark entry payload for vault scaling measurement.",
        ).to_dict()
        for i in range(num_entries)
    ]
    return json.dumps({"entries": entries}, separators=(",", ":")).encode("utf-8")


def benchmark_kdfs(repetitions: int = 10) -> list[dict[str, object]]:
    password = "BenchmarkMasterPassword!2026"
    salt = generate_salt()

    profiles = [
        ("Argon2id (Low: 19 MiB, t=2, p=1)", "argon2id", Argon2Params(memory_cost=19456, time_cost=2, parallelism=1)),
        ("Argon2id (Default: 64 MiB, t=3, p=4)", "argon2id", Argon2Params(memory_cost=65536, time_cost=3, parallelism=4)),
        ("Argon2id (High: 128 MiB, t=4, p=4)", "argon2id", Argon2Params(memory_cost=131072, time_cost=4, parallelism=4)),
        ("PBKDF2-HMAC-SHA256 (600k iter)", "pbkdf2", 600_000),
    ]

    rows: list[dict[str, object]] = []
    for label, kind, cfg in profiles:
        # Warm-up run
        if kind == "argon2id":
            derive_kek(password, salt, cfg)  # type: ignore[arg-type]
        else:
            derive_key_pbkdf2_sha256(password, salt, iterations=int(cfg))  # type: ignore[arg-type]

        timings_ms: list[float] = []
        for _ in range(repetitions):
            t0 = time.perf_counter()
            if kind == "argon2id":
                derive_kek(password, salt, cfg)  # type: ignore[arg-type]
            else:
                derive_key_pbkdf2_sha256(password, salt, iterations=int(cfg))  # type: ignore[arg-type]
            timings_ms.append((time.perf_counter() - t0) * 1000.0)

        mean_ms = statistics.mean(timings_ms)
        rows.append(
            {
                "profile": label,
                "repetitions": repetitions,
                "mean_ms": round(mean_ms, 2),
                "median_ms": round(statistics.median(timings_ms), 2),
                "stdev_ms": round(statistics.stdev(timings_ms), 2) if repetitions > 1 else 0.0,
                "min_ms": round(min(timings_ms), 2),
                "max_ms": round(max(timings_ms), 2),
                "guesses_per_sec_single_host": round(1000.0 / mean_ms, 2),
            }
        )
    return rows


def benchmark_aead_scaling(repetitions: int = 30) -> list[dict[str, object]]:
    entry_counts = [10, 100, 500, 1000, 5000]
    key = generate_key()
    aad = b"VAULT-PAYLOAD|{\"format\":\"PassVolt-v1\",\"revision\":1,\"version\":1}"

    rows: list[dict[str, object]] = []
    for count in entry_counts:
        payload = _make_payload(count)
        size_bytes = len(payload)
        size_mb = size_bytes / (1024 * 1024)

        # Warm-up
        nonce_w, ct_w = aes_gcm_encrypt(key, payload, aad)
        aes_gcm_decrypt(key, nonce_w, ct_w, aad)

        enc_ms: list[float] = []
        dec_ms: list[float] = []
        for _ in range(repetitions):
            t0 = time.perf_counter()
            nonce, ct = aes_gcm_encrypt(key, payload, aad)
            enc_ms.append((time.perf_counter() - t0) * 1000.0)

            t1 = time.perf_counter()
            out = aes_gcm_decrypt(key, nonce, ct, aad)
            dec_ms.append((time.perf_counter() - t1) * 1000.0)
            assert len(out) == size_bytes

        mean_enc = statistics.mean(enc_ms)
        mean_dec = statistics.mean(dec_ms)
        enc_tp = size_mb / (mean_enc / 1000.0) if mean_enc > 0 else 0.0
        dec_tp = size_mb / (mean_dec / 1000.0) if mean_dec > 0 else 0.0

        rows.append(
            {
                "entries": count,
                "payload_bytes": size_bytes,
                "payload_kb": round(size_bytes / 1024.0, 2),
                "repetitions": repetitions,
                "encrypt_mean_ms": round(mean_enc, 4),
                "encrypt_stdev_ms": round(statistics.stdev(enc_ms), 4),
                "decrypt_mean_ms": round(mean_dec, 4),
                "decrypt_stdev_ms": round(statistics.stdev(dec_ms), 4),
                "encrypt_throughput_mb_s": round(enc_tp, 2),
                "decrypt_throughput_mb_s": round(dec_tp, 2),
            }
        )
    return rows


def benchmark_rewrap(repetitions: int = 5) -> list[dict[str, object]]:
    params = Argon2Params(memory_cost=65536, time_cost=3, parallelism=4)
    rows: list[dict[str, object]] = []
    for count in [10, 1000, 5000]:
        payload = _make_payload(count)
        env, dek = create_envelope("OldMaster#2026", payload, params=params)
        timings_ms: list[float] = []
        for i in range(repetitions):
            t0 = time.perf_counter()
            env = rewrap_dek(dek, env, f"NewMaster#{i}", payload, new_params=params)
            timings_ms.append((time.perf_counter() - t0) * 1000.0)
        rows.append(
            {
                "entries": count,
                "payload_kb": round(len(payload) / 1024.0, 2),
                "repetitions": repetitions,
                "rewrap_mean_ms": round(statistics.mean(timings_ms), 2),
                "rewrap_stdev_ms": round(statistics.stdev(timings_ms), 2) if repetitions > 1 else 0.0,
            }
        )
    return rows


def _write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    if not rows:
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def _plot_kdf(rows: list[dict[str, object]], out_path: Path) -> None:
    labels = [
        "Argon2id\n(19 MiB, t=2)",
        "Argon2id\n(64 MiB, t=3)\n[Default]",
        "Argon2id\n(128 MiB, t=4)",
        "PBKDF2-SHA256\n(600k iter)",
    ]
    means = [float(r["mean_ms"]) for r in rows]
    stds = [float(r["stdev_ms"]) for r in rows]
    colors = ["#4C72B0", "#2A5783", "#1B3B5C", "#8C8C8C"]

    fig, ax = plt.subplots(figsize=(6.2, 3.4), dpi=300)
    bars = ax.bar(labels, means, yerr=stds, capsize=4, color=colors, edgecolor="#222222", linewidth=0.7, width=0.58)
    ax.set_ylabel("Derivation Time (ms)", fontsize=9)
    ax.set_title("Key Derivation Latency: Argon2id Profiles vs. PBKDF2-HMAC-SHA256", fontsize=9.5, pad=10)
    ax.grid(axis="y", linestyle="--", alpha=0.45)
    ax.set_axisbelow(True)
    ax.tick_params(axis="both", labelsize=8)

    max_val = max(means) if means else 1.0
    ax.set_ylim(0, max_val * 1.22)
    for bar, val in zip(bars, means):
        ax.text(
            bar.get_x() + bar.get_width() / 2.0,
            val + max_val * 0.04,
            f"{val:.1f} ms",
            ha="center",
            va="bottom",
            fontsize=8,
            fontweight="bold",
        )

    fig.tight_layout()
    fig.savefig(out_path, dpi=300)
    plt.close(fig)


def _plot_aead(rows: list[dict[str, object]], out_path: Path) -> None:
    sizes_kb = [float(r["payload_kb"]) for r in rows]
    enc_ms = [float(r["encrypt_mean_ms"]) for r in rows]
    dec_ms = [float(r["decrypt_mean_ms"]) for r in rows]
    enc_tp = [float(r["encrypt_throughput_mb_s"]) for r in rows]
    dec_tp = [float(r["decrypt_throughput_mb_s"]) for r in rows]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 3.1), dpi=300)

    ax1.plot(sizes_kb, enc_ms, marker="o", linewidth=1.6, color="#2A5783", label="Encrypt")
    ax1.plot(sizes_kb, dec_ms, marker="s", linewidth=1.6, linestyle="--", color="#C44E52", label="Decrypt")
    ax1.set_xlabel("Vault Payload Size (KB)", fontsize=8.5)
    ax1.set_ylabel("Mean Time (ms)", fontsize=8.5)
    ax1.set_title("AES-256-GCM Latency", fontsize=9)
    ax1.grid(True, linestyle="--", alpha=0.45)
    ax1.tick_params(labelsize=8)
    ax1.legend(fontsize=8)

    ax2.plot(sizes_kb, enc_tp, marker="o", linewidth=1.6, color="#2A5783", label="Encrypt")
    ax2.plot(sizes_kb, dec_tp, marker="s", linewidth=1.6, linestyle="--", color="#C44E52", label="Decrypt")
    ax2.set_xlabel("Vault Payload Size (KB)", fontsize=8.5)
    ax2.set_ylabel("Throughput (MB/s)", fontsize=8.5)
    ax2.set_title("AES-256-GCM Throughput", fontsize=9)
    ax2.grid(True, linestyle="--", alpha=0.45)
    ax2.tick_params(labelsize=8)
    ax2.legend(fontsize=8)

    fig.tight_layout()
    fig.savefig(out_path, dpi=300)
    plt.close(fig)


def main() -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    env = _collect_environment()
    print("Benchmark environment:", json.dumps(env, indent=2))

    print("\nRunning KDF benchmark (10 repetitions each)...")
    kdf_rows = benchmark_kdfs(repetitions=10)
    _write_csv(RESULTS_DIR / "kdf_benchmark.csv", kdf_rows)
    _plot_kdf(kdf_rows, RESULTS_DIR / "fig_kdf_comparison.png")

    print("Running AES-256-GCM scaling benchmark (30 repetitions each)...")
    aead_rows = benchmark_aead_scaling(repetitions=30)
    _write_csv(RESULTS_DIR / "aead_benchmark.csv", aead_rows)
    _plot_aead(aead_rows, RESULTS_DIR / "fig_aead_scaling.png")

    print("Running DEK re-wrap benchmark (5 repetitions each)...")
    rewrap_rows = benchmark_rewrap(repetitions=5)
    _write_csv(RESULTS_DIR / "rewrap_benchmark.csv", rewrap_rows)

    summary = {
        "environment": env,
        "kdf_benchmark": kdf_rows,
        "aead_benchmark": aead_rows,
        "rewrap_benchmark": rewrap_rows,
    }
    (RESULTS_DIR / "benchmark_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("\n=== KDF Benchmark ===")
    for row in kdf_rows:
        print(f"  {row['profile']}: mean={row['mean_ms']} ms (sd={row['stdev_ms']} ms), ~{row['guesses_per_sec_single_host']} guesses/s")

    print("\n=== AES-256-GCM Scaling Benchmark ===")
    for row in aead_rows:
        print(
            f"  {row['entries']:4d} entries ({row['payload_kb']:7.2f} KB): "
            f"enc={row['encrypt_mean_ms']:.4f} ms ({row['encrypt_throughput_mb_s']:.1f} MB/s), "
            f"dec={row['decrypt_mean_ms']:.4f} ms ({row['decrypt_throughput_mb_s']:.1f} MB/s)"
        )

    print("\n=== Master Password Change (DEK Re-wrap) ===")
    for row in rewrap_rows:
        print(f"  {row['entries']:4d} entries ({row['payload_kb']:7.2f} KB): mean={row['rewrap_mean_ms']} ms")


if __name__ == "__main__":
    main()
